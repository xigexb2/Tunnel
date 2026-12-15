//! 原生转发的计量绑定到实际使用的提供端与凭据代次。

use super::Route;
use crate::relay::FlowMetrics;
use std::sync::Arc;
use tunnel_session::Traffic;
use tunnel_storage::SERVER_PROVIDER;
use tunnel_transport::bandwidth::ProviderBandwidth;

impl Route {
    /// 服务端直连只受映射和链路限速约束，不登记设备级限速对象。
    pub(super) async fn provider_limits(&self, member: usize) -> Option<Arc<ProviderBandwidth>> {
        let provider = self.backends.provider(self, member);
        if provider == SERVER_PROVIDER {
            return None;
        }
        Some(self.state.provider_bandwidth(provider).await)
    }

    pub(super) async fn relay_traffic(&self, member: usize, generation: i64) -> Arc<Traffic> {
        let provider = self.backends.provider(self, member);
        self.state
            .history
            .relay_traffic(&self.owner, provider, generation, &self.mapping.path)
            .await
    }

    pub(super) fn metrics<'a>(&'a self, attribution: &'a Traffic) -> FlowMetrics<'a> {
        FlowMetrics::new(&self.account_traffic, &self.traffic, attribution)
    }
}
