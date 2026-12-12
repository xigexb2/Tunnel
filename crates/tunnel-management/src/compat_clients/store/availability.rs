//! 客户端目录共享不含凭据的协议状态快照。
//!
//! author: xigexb
//! data: 2026-12-12T14:03:39+08:00
//! since: 0.0.2

use super::CompatClients;
use anyhow::Result;
use std::sync::Arc;

impl CompatClients {
    /// 缓存不含密钥的协议开关和旧设备关联，避免实时目录轮询反复解封全部接入凭据。
    pub(crate) async fn availability(
        &self,
    ) -> Result<Arc<crate::client_registry::types::Availability>> {
        if let Some(cached) = self.0.availability.read().await.as_ref() {
            return Ok(cached.clone());
        }
        let mut snapshot = self.0.availability.write().await;
        if let Some(cached) = snapshot.as_ref() {
            return Ok(cached.clone());
        }
        let (frp, neutrino) = self.load().await?;
        let available = Arc::new(crate::client_registry::types::Availability::from_settings(
            frp, neutrino,
        ));
        *snapshot = Some(available.clone());
        Ok(available)
    }

    /// 协议设置或设备关联成功写入后，下一次读取重新获取一致快照。
    pub(super) async fn invalidate_availability(&self) {
        self.0.availability.write().await.take();
    }
}
