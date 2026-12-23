//! DDNS 客户端探测计划和服务端回显响应的严格解析。

use crate::{AddressFamily, ObservedAddress, normalize_address};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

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
            validate_probe_url(url)?;
        }
        Ok(())
    }
}

/// 校验公网探测地址，拒绝可直接指向本机或内网的 HTTPS 端点。
///
/// 域名解析可能由代理完成，调用方还应在实际连接层执行网络出口策略。
/// 这里先拦截 IP 字面量和常见内部域名，避免把管理配置误当成任意内网探针。
pub fn validate_probe_url(value: &str) -> Result<()> {
    ensure!(value.len() <= 512, "DDNS 探测地址过长");
    let url = Url::parse(value).map_err(|_| anyhow::anyhow!("DDNS 探测地址无效"))?;
    ensure!(url.scheme() == "https", "DDNS 探测地址必须使用 HTTPS");
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "DDNS 探测地址不能包含凭据"
    );
    let Some(host) = url.host() else {
        anyhow::bail!("DDNS 探测地址缺少主机");
    };
    match host {
        Host::Ipv4(address) => ensure!(is_public_ipv4(address), "DDNS 探测地址不能指向内网"),
        Host::Ipv6(address) => ensure!(is_public_ipv6(address), "DDNS 探测地址不能指向内网"),
        Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            ensure!(
                !domain.is_empty()
                    && domain != "localhost"
                    && !domain.ends_with(".localhost")
                    && !domain.ends_with(".local")
                    && !domain.ends_with(".internal")
                    && !domain.ends_with(".lan")
                    && !domain.ends_with(".home.arpa"),
                "DDNS 探测地址不能使用内部域名"
            );
        }
    }
    Ok(())
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let [first, second, third, _] = address.octets();
    !(first == 0
        || first == 10
        || first == 127
        || (first == 100 && (64..=127).contains(&second))
        || (first == 169 && second == 254)
        || (first == 172 && (16..=31).contains(&second))
        || (first == 192 && second == 0)
        || (first == 192 && second == 168)
        || (first == 192 && second == 88 && third == 99)
        || (first == 198 && (18..=19).contains(&second))
        || (first >= 224)
        || address.is_private()
        || address.is_unspecified()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_broadcast()
        || address.is_documentation()
        || address.is_multicast())
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segments = address.segments();
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_unique_local()
        || address.is_unicast_link_local()
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000)
        || (segments[0] == 0x2001 && segments[1] == 0x0020)
        || (segments[0] == 0x3fff)
        || address.is_multicast())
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
