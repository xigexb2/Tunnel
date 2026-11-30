//! 原生转发的计量绑定到实际使用的提供端与凭据代次。

use super::Route;
use crate::relay::FlowMetrics;
use std::sync::Arc;
use tunnel_session::Traffic;

impl Route {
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
