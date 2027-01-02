//! Endpoint 端口状态的认证租约缓存。

use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;
use tunnel_protocol::endpoint_port_status::{Protocol, Report, Usage};
use uuid::Uuid;

const MAX_CLOCK_SKEW_SECONDS: i64 = 5;

#[derive(Clone, Default)]
pub struct EndpointPortStatusCache(Arc<RwLock<CacheState>>);

#[derive(Default)]
struct CacheState {
    statuses: HashMap<Key, Lease>,
    /// 当前 Endpoint 控制连接代次。旧连接上报必须被丢弃，避免旧状态覆盖新状态。
    generations: HashMap<String, Uuid>,
}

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
    /// 登记新的控制连接代次并清理旧代次的状态。
    pub async fn activate(&self, endpoint_id: &str, generation: Uuid) {
        let mut state = self.0.write().await;
        state.generations.insert(endpoint_id.to_owned(), generation);
        state
            .statuses
            .retain(|key, lease| key.endpoint_id != endpoint_id || lease.generation == generation);
    }

    /// 业务授权变化后立即撤销原状态，不影响刚接管的新控制连接。
    pub async fn invalidate(&self, endpoint_id: &str, generation: Uuid) {
        self.0
            .write()
            .await
            .statuses
            .retain(|key, lease| key.endpoint_id != endpoint_id || lease.generation != generation);
    }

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
        let mut state = self.0.write().await;
        // 控制连接切换后，旧连接仍可能有排队消息。静默丢弃旧代次，不能让它
        // 清空或覆盖新连接已经上报的可信状态。
        if state
            .generations
            .get(endpoint_id)
            .is_some_and(|active| *active != generation)
        {
            return Ok(());
        }
        state
            .generations
            .entry(endpoint_id.to_owned())
            .or_insert(generation);
        state
            .statuses
            .retain(|key, _| key.endpoint_id != endpoint_id);
        for entry in &report.entries {
            state.statuses.insert(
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
        let mut state = self.0.write().await;
        state
            .statuses
            .retain(|_, lease| lease.expires_at.saturating_add(MAX_CLOCK_SKEW_SECONDS) >= now);
        let active_generation = state.generations.get(endpoint_id).copied();
        state
            .statuses
            .iter()
            .filter_map(|(key, lease)| {
                (key.endpoint_id == endpoint_id
                    && active_generation.is_none_or(|generation| lease.generation == generation)
                    && lease.expires_at > now)
                    .then_some(((key.port, key.protocol), lease.usage))
            })
            .collect()
    }

    /// 控制连接关闭时只撤销本代连接的状态，避免清空新连接已提交的快照。
    pub async fn clear_generation(&self, endpoint_id: &str, generation: Uuid) {
        let mut state = self.0.write().await;
        if state.generations.get(endpoint_id) == Some(&generation) {
            state.generations.remove(endpoint_id);
            state.statuses.retain(|key, lease| {
                key.endpoint_id != endpoint_id || lease.generation != generation
            });
        }
    }

    /// 返回缓存条目数量，供运行态诊断和测试使用。
    pub async fn len(&self) -> usize {
        self.0.read().await.statuses.len()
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
            .statuses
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
            sequence: 1,
            digest: "a".repeat(64),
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

    #[tokio::test]
    async fn ignores_late_report_from_replaced_generation() {
        let cache = EndpointPortStatusCache::default();
        let old_generation = Uuid::new_v4();
        let new_generation = Uuid::new_v4();
        cache.activate("endpoint-a", old_generation).await;
        cache
            .record("endpoint-a", old_generation, &report())
            .await
            .unwrap();
        cache.activate("endpoint-a", new_generation).await;
        let mut next = report();
        next.entries[0].usage = Usage::Occupied;
        cache
            .record("endpoint-a", old_generation, &next)
            .await
            .unwrap();
        assert!(cache.snapshot("endpoint-a").await.is_empty());
        cache
            .record("endpoint-a", new_generation, &report())
            .await
            .unwrap();
        assert_eq!(
            cache
                .snapshot("endpoint-a")
                .await
                .get(&(9651, Protocol::Tcp)),
            Some(&Usage::Used)
        );
    }
}
