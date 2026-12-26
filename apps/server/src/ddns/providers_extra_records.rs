//! 公共 REST 服务商共用的区域和地址记录转换。

use anyhow::{Result, anyhow};
use serde_json::Value;
use std::net::IpAddr;
use tunnel_ddns::{
    AddressFamily, DdnsRecordType, DdnsRecordValue, ObservedAddress, ProviderRecord,
    ProviderUpdateRequest, ProviderUpdateResult,
};

pub(super) fn longest_zone(value: &Value, name: &str) -> Result<String> {
    value
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .filter_map(|row| row["name"].as_str().or_else(|| row["domain"].as_str()))
                .filter(|zone| name == *zone || name.ends_with(&format!(".{zone}")))
                .max_by_key(|zone| zone.len())
        })
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("DNS 区域不存在"))
}

pub(super) fn longest_suffix(name: &str) -> String {
    let labels = name.trim_end_matches('.').split('.').collect::<Vec<_>>();
    labels[labels.len().saturating_sub(2)..].join(".")
}

pub(super) fn subdomain(name: &str, zone: &str) -> String {
    name.trim_end_matches('.')
        .strip_suffix(&format!(".{zone}"))
        .unwrap_or("@")
        .to_owned()
}

pub(super) fn record_from(
    record: Option<&Value>,
    name: &str,
    family: AddressFamily,
    value_key: &str,
    ttl_key: &str,
) -> ProviderRecord {
    let value = record
        .and_then(|row| row[value_key].as_str())
        .and_then(|value| value.parse::<IpAddr>().ok())
        .and_then(|value| ObservedAddress::new(value, family).ok());
    ProviderRecord {
        record_id: record.and_then(|row| {
            row["id"]
                .as_i64()
                .map(|id| id.to_string())
                .or_else(|| row["id"].as_str().map(str::to_owned))
        }),
        name: name.to_owned(),
        record_type: DdnsRecordType::from(family),
        family,
        value: value.map(DdnsRecordValue::Address),
        ttl: record.and_then(|row| row[ttl_key].as_u64().map(|ttl| ttl as u32)),
        owner_marker: None,
    }
}

pub(super) fn result(request: &ProviderUpdateRequest, id: Option<String>) -> ProviderUpdateResult {
    ProviderUpdateResult {
        record_id: id,
        value: request.value.clone(),
        verified: true,
    }
}
