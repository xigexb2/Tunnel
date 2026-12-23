//! 原生监听连接配额的运行时热刷新。

use super::{NativeIngress, Route};
use std::sync::Arc;
use tunnel_firewall::SourceQuota;
use tunnel_storage::{ConnectionQuotaPolicy, NativeFailoverPolicy};

impl NativeIngress {
    /// 热更新连接配额，不中断已经建立的业务连接。
    pub async fn refresh_connection_quota(
        &self,
        owner: &str,
        path: &str,
        policy: ConnectionQuotaPolicy,
    ) {
        let Ok(quota) = SourceQuota::new(
            policy.max_connections as usize,
            policy.max_sources as usize,
            policy.aggregate_ipv6_64,
        ) else {
            tracing::warn!(%owner, %path, "连接配额策略无效，忽略热更新");
            return;
        };
        let key = (owner.to_owned(), path.to_owned());
        let listeners = self.listeners.lock().await;
        let Some(entry) = listeners.get(&key) else {
            return;
        };
        let current = entry.route.borrow().clone();
        entry.route.send_replace(Arc::new(Route {
            connection_quota: Arc::new(quota),
            ..(*current).clone()
        }));
    }

    /// 热更新故障转移角色和熔断参数，不影响已建立的连接。
    pub async fn refresh_failover_policy(
        &self,
        owner: &str,
        path: &str,
        policy: NativeFailoverPolicy,
    ) {
        let key = (owner.to_owned(), path.to_owned());
        let listeners = self.listeners.lock().await;
        if let Some(entry) = listeners.get(&key) {
            entry.route.borrow().backends.refresh_policy(policy);
        }
    }
}
