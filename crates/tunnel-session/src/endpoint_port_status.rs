//! Endpoint 端口状态的认证租约缓存。

use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;
use tunnel_protocol::endpoint_port_status::{Protocol, Report, Usage};
use uuid::Uuid;

const MAX_CLOCK_SKEW_SECONDS: i64 = 5;

#[derive(Clone, Default)]
pub struct EndpointPortStatusCache(Arc<RwLock<HashMap<Key, Lease>>>);

#[derive(Clone, Eq, Hash, PartialEq)]
struct Key {
    endpoint_id: String,
    port: u16,
    protocol: Protocol,
}

struct Lease {
    generation: Uuid,
    revision: String,
    usage: Usage,
    expires_at: i64,
}

impl EndpointPortStatusCache {
    /// 仅由已认证 Endpoint 控制连接写入状态，空报告会撤销该连接的旧快照。
    pub async fn record(
        &self,
        endpoint_id: &str,
        generation: Uuid,
        report: &Report,
    ) -> anyhow::Result<()> {
        report.validate()?;
        let now = tunnel_pki::now();
        let expires_at = now.saturating_add(i64::from(report.lease_seconds));
        let mut statuses = self.0.write().await;
        statuses.retain(|key, lease| {
            key.endpoint_id != endpoint_id
                || (lease.generation != generation && lease.expires_at > now)
        });
        for entry in &report.entries {
            statuses.insert(
                Key {
                    endpoint_id: endpoint_id.to_owned(),
                    port: entry.port,
                    protocol: entry.protocol,
                },
                Lease {
                    generation,
                    revision: report.revision.clone(),
                    usage: entry.usage,
                    expires_at,
                },
            );
        }
        Ok(())
    }

    /// 读取 Endpoint 的最新快照，过期租约会在同一把锁内清理。
    pub async fn snapshot(&self, endpoint_id: &str) -> HashMap<(u16, Protocol), Usage> {
        let now = tunnel_pki::now();
        let mut statuses = self.0.write().await;
        statuses.retain(|_, lease| lease.expires_at.saturating_add(MAX_CLOCK_SKEW_SECONDS) >= now);
        statuses
            .iter()
            .filter_map(|(key, lease)| {
                (key.endpoint_id == endpoint_id && lease.expires_at >= now)
                    .then_some(((key.port, key.protocol), lease.usage))
            })
            .collect()
    }

    /// 控制连接关闭时只撤销本代连接的状态，避免清空新连接已提交的快照。
    pub async fn clear_generation(&self, endpoint_id: &str, generation: Uuid) {
        self.0
            .write()
            .await
            .retain(|key, lease| key.endpoint_id != endpoint_id || lease.generation != generation);
    }

    /// 返回缓存条目数量，供运行态诊断和测试使用。
    pub async fn len(&self) -> usize {
        self.0.read().await.len()
    }

    /// 读取条目修订，避免编译器把修订字段误认为未使用。
    pub async fn revision(
        &self,
        endpoint_id: &str,
        port: u16,
        protocol: Protocol,
    ) -> Option<String> {
        self.0
            .read()
            .await
            .get(&Key {
                endpoint_id: endpoint_id.to_owned(),
                port,
                protocol,
            })
            .map(|lease| lease.revision.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        Report {
            revision: "r1".into(),
            lease_seconds: 30,
            entries: vec![tunnel_protocol::endpoint_port_status::Entry {
                port: 9651,
                protocol: Protocol::Tcp,
                usage: Usage::Used,
            }],
        }
    }

    #[tokio::test]
    async fn records_and_clears_generation_snapshot() {
        let cache = EndpointPortStatusCache::default();
        let generation = Uuid::new_v4();
        cache
            .record("endpoint-a", generation, &report())
            .await
            .unwrap();
        let snapshot = cache.snapshot("endpoint-a").await;
        assert_eq!(snapshot.get(&(9651, Protocol::Tcp)), Some(&Usage::Used));
        cache.clear_generation("endpoint-a", generation).await;
        assert!(cache.snapshot("endpoint-a").await.is_empty());
    }
}
