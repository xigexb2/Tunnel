//! 让同一账号和映射的现有会话共享可热更新的业务字节桶。

use crate::State;
use std::sync::Arc;
use tunnel_transport::bandwidth::{BandwidthLimiter, BandwidthLimits};

impl State {
    /// 在已授权的映射上下文内获取共享限速对象，后续转发无需访问路由索引。
    pub async fn route_bandwidth(&self, owner: &str, path: &str) -> Arc<BandwidthLimiter> {
        self.routes
            .lock()
            .await
            .entry(owner.to_owned())
            .or_default()
            .entry(path.to_owned())
            .or_default()
            .bandwidth
            .clone()
    }

    /// 在配置事务成功后调用，原位发布到所有持有该映射对象的会话。
    pub async fn update_route_bandwidth(&self, owner: &str, path: &str, limits: BandwidthLimits) {
        self.route_bandwidth(owner, path).await.replace(limits);
    }

    /// 监听入口开始受理访问前恢复聚合预算。
    pub async fn restore_route_bandwidth(&self) -> anyhow::Result<()> {
        let (mut owner, mut path) = (String::new(), String::new());
        loop {
            let entries = self.db.mapping_bandwidth_page(&owner, &path).await?;
            if entries.is_empty() {
                return Ok(());
            }
            for (next_owner, next_path, limits) in entries {
                self.update_route_bandwidth(&next_owner, &next_path, limits)
                    .await;
                (owner, path) = (next_owner, next_path);
            }
        }
    }
}
