//! Endpoint 端口监听状态上报协议。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_ENTRIES: usize = 512;
pub const MAX_LEASE_SECONDS: u8 = 120;

/// Endpoint 端口探测协议，按 TCP 和 UDP 分开记录。
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

/// Endpoint 对单个端口协议的最新判断。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Usage {
    Available,
    Allocated,
    Used,
    Occupied,
}

/// 一个 Endpoint 端口协议状态，不携带 Endpoint 编号，编号由认证控制连接注入。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub port: u16,
    pub protocol: Protocol,
    pub usage: Usage,
}

/// Endpoint 端口状态租约。服务端必须在 lease 到期后丢弃状态。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub revision: String,
    pub sequence: u64,
    pub digest: String,
    pub lease_seconds: u8,
    pub entries: Vec<Entry>,
}

impl Report {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.revision.is_empty() && self.revision.len() <= 4096,
            "Endpoint 端口状态修订无效"
        );
        ensure!(
            (1..=MAX_LEASE_SECONDS).contains(&self.lease_seconds),
            "Endpoint 端口状态租约无效"
        );
        ensure!(
            self.entries.len() <= MAX_ENTRIES,
            "Endpoint 端口状态数量超限"
        );
        ensure!(
            self.sequence > 0
                && self.digest.len() == 64
                && self.digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "Endpoint 端口状态快照无效"
        );
        let mut keys = HashSet::with_capacity(self.entries.len());
        for entry in &self.entries {
            ensure!(entry.port != 0, "Endpoint 端口状态端口号无效");
            ensure!(
                keys.insert((entry.port, entry.protocol)),
                "Endpoint 端口状态重复"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, Protocol, Report, Usage};

    #[test]
    fn rejects_duplicate_port_protocol() {
        let report = Report {
            revision: "1".into(),
            sequence: 1,
            digest: "a".repeat(64),
            lease_seconds: 30,
            entries: vec![
                Entry {
                    port: 8080,
                    protocol: Protocol::Tcp,
                    usage: Usage::Used,
                },
                Entry {
                    port: 8080,
                    protocol: Protocol::Tcp,
                    usage: Usage::Occupied,
                },
            ],
        };
        assert!(report.validate().is_err());
    }

    #[test]
    fn accepts_distinct_protocols_on_same_port() {
        let report = Report {
            revision: "1".into(),
            sequence: 1,
            digest: "a".repeat(64),
            lease_seconds: 30,
            entries: vec![
                Entry {
                    port: 8080,
                    protocol: Protocol::Tcp,
                    usage: Usage::Used,
                },
                Entry {
                    port: 8080,
                    protocol: Protocol::Udp,
                    usage: Usage::Available,
                },
            ],
        };
        assert!(report.validate().is_ok());
    }
}
