use super::Route;
use anyhow::Result;
use std::net::{IpAddr, SocketAddr};
use tunnel_storage::{AccessDecision, SecurityProtocol};

impl Route {
    pub(super) async fn admit_user(&self, source: IpAddr) -> Result<()> {
        self.hooks
            .admit_user(
                &self.state,
                &self.owner,
                (&self.mapping).into(),
                source,
                None,
            )
            .await
    }

    /// 规则按来源 IP 和实际监听端口判断，日志保留对端端口供排障。
    pub(super) fn decision(
        &self,
        peer: SocketAddr,
        protocol: SecurityProtocol,
    ) -> Option<AccessDecision<'_>> {
        self.access
            .as_ref()
            .map(|policy| policy.inspect_for(peer.ip(), Some(protocol), self.mapping.port))
    }

    pub(super) fn log_decision(
        &self,
        peer: SocketAddr,
        protocol: SecurityProtocol,
        hit: Option<&AccessDecision<'_>>,
    ) -> (bool, Option<usize>) {
        crate::private_access::security::record(
            hit,
            peer,
            protocol,
            self.mapping.port.unwrap_or_default(),
            &self.mapping.label,
            &self.mapping.provider,
        )
    }

    pub(super) fn udp_rule(&self, peer: SocketAddr) -> Option<usize> {
        self.decision(peer, SecurityProtocol::Udp)
            .and_then(|decision| decision.result().1)
    }
}
