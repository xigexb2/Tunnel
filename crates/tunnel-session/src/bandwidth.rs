//! 为同一账号和映射的会话发布可热更新的带宽策略

use crate::State;
use std::sync::Arc;
use tunnel_transport::bandwidth::{BandwidthLimiter, BandwidthLimits, ProviderBandwidth};

impl State {
    /// 终止已删除设备的连接并释放默认限速对象
    pub async fn finalize_device_deletion(&self, device: &str) {
        self.stop_device(device).await;
        self.provider_bandwidth.write().await.remove(device);
        self.client_protocols.remove(device).await;
    }

    /// 已认证的连接共享提供设备默认值，改速只修改同一个对象
    pub async fn provider_bandwidth(&self, device: &str) -> Arc<ProviderBandwidth> {
        if let Some(limits) = self.provider_bandwidth.read().await.get(device) {
            return Arc::clone(limits);
        }
        Arc::clone(
            self.provider_bandwidth
                .write()
                .await
                .entry(device.to_owned())
                .or_default(),
        )
    }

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

    /// 监听入口开始受理访问前恢复持久化带宽策略
    pub async fn restore_route_bandwidth(&self) -> anyhow::Result<()> {
        self.restore_provider_bandwidth().await?;
        self.restore_route_quotas().await?;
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

    async fn restore_provider_bandwidth(&self) -> anyhow::Result<()> {
        let mut device = String::new();
        loop {
            let entries = self.db.device_bandwidth_page(&device).await?;
            if entries.is_empty() {
                return Ok(());
            }
            for (next_device, limits) in entries {
                self.provider_bandwidth(&next_device).await.replace(limits);
                device = next_device;
            }
        }
    }
}
