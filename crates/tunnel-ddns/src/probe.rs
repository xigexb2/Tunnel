//! DDNS 客户端探测计划和服务端回显响应的严格解析。

use crate::{AddressFamily, ObservedAddress, normalize_address};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProbePlan {
    pub urls: Vec<String>,
    pub family: AddressFamily,
    pub timeout_ms: u32,
    pub sequence: u64,
}

impl ProbePlan {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.urls.is_empty() && self.urls.len() <= 8,
            "DDNS 探测源数量无效"
        );
        ensure!(
            (500..=30_000).contains(&self.timeout_ms),
            "DDNS 探测超时无效"
        );
        ensure!(self.sequence > 0, "DDNS 探测序列无效");
        for url in &self.urls {
            ensure!(
                url.starts_with("https://") && url.len() <= 512,
                "DDNS 探测源必须使用 HTTPS"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EchoResponse {
    pub address: String,
    pub family: AddressFamily,
    pub observed_at: i64,
}

impl EchoResponse {
    pub fn into_address(self) -> Result<ObservedAddress> {
        let address = self
            .address
            .parse()
            .map_err(|_| anyhow::anyhow!("回显地址无效"))?;
        ensure!(
            self.family == AddressFamily::of(address),
            "回显地址族不匹配"
        );
        normalize_address(&self.address, self.family)
    }
}

pub fn consensus(observations: &[ObservedAddress], required: usize) -> Option<ObservedAddress> {
    if observations.is_empty() || required == 0 {
        return None;
    }
    let mut counts = std::collections::HashMap::new();
    for observation in observations {
        *counts.entry(observation.address).or_insert(0usize) += 1;
    }
    counts
        .into_iter()
        .find(|(_, count)| *count >= required)
        .map(|(address, _)| ObservedAddress {
            family: AddressFamily::of(address),
            address,
        })
}
