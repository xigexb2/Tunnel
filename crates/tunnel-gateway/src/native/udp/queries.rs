//! 一次请求对应独立工作连接，响应超时或取消后即释放。

use super::{
    HEADER_BUDGET, MAX_CREDIT, PacketSocket, RESPONSE_MULTIPLIER, Route, open_work, upstream,
};
use crate::relay::FlowQuota;
use anyhow::Result;
use std::time::Duration;
use tokio::{
    sync::mpsc,
    time::{Instant, timeout, timeout_at},
};
use tunnel_session::{ActiveLink, ActiveLinkKind, ActiveLinkMetadata};
use tunnel_storage::UdpPolicy;
use tunnel_transport::{bandwidth::BandwidthLimiter, udp_packet::Flow};

pub(super) async fn forward_queries(
    listener: &PacketSocket,
    flow: Flow,
    route: &Route,
    policy: UdpPolicy,
    queue: &mut mpsc::Receiver<Vec<u8>>,
    quota: FlowQuota<'_>,
) -> Result<()> {
    // 每条请求使用独立目标套接字，迟到响应不会被计入下一条请求。
    let mut defaults = Vec::with_capacity(route.backends.extra().len() + 1);
    for index in 0..=route.backends.extra().len() {
        defaults.push(route.provider_limits(index).await);
    }
    let mut bandwidths: Vec<_> = defaults
        .iter()
        .map(|default| route.bandwidth.connection_with_defaults(default.as_deref()))
        .collect();
    let grouped = bandwidths.len() > 1;
    let mut preferred = None;
    while let Ok(Some(raw)) = timeout(Duration::from_secs(60), queue.recv()).await {
        let len = raw.len() - 1;
        if !grouped && !bandwidths[0].ingress.try_acquire(len as u64) {
            continue;
        }
        let (bound, member) = open_work(route, flow, preferred).await?;
        if grouped && !bandwidths[member].ingress.try_acquire(len as u64) {
            continue;
        }
        preferred = Some(member);
        let attribution = route.relay_traffic(member, bound.generation()).await;
        let bandwidth = &mut bandwidths[member];
        let provider = route.backends.provider(route, member);
        let (_, security_rule) =
            route.access_decision(flow.peer.ip(), tunnel_storage::SecurityProtocol::Udp);
        let link = route.state.active_links.register(ActiveLinkMetadata {
            owner: route.owner.to_string(),
            path: route.mapping.path.clone(),
            kind: ActiveLinkKind::NativeUdp,
            transport: bound.transport(),
            peer: Some(flow.peer),
            provider: Some(provider.into()),
            visitor: None,
            target: Some(route.mapping.target.clone()),
            security_rule: security_rule.map(|index| format!("index:{index}")),
            public_route: false,
            can_limit: true,
        });
        link.as_ref().map(ActiveLink::establish);
        let limiter = BandwidthLimiter::default();
        let mut override_bandwidth =
            limiter.connection_with_override(None, link.as_ref().map(ActiveLink::bandwidth));
        if !override_bandwidth.ingress.try_acquire(len as u64) {
            continue;
        }
        let metrics = route.metrics(&attribution).with_link(link.as_ref());
        let _active = metrics.route.track_session();
        let _udp = metrics.account.track_udp();
        let (mut out, mut input, lease) =
            upstream::split(bound, flow, route.mapping.proxy_protocol)?;
        tokio::select! {
            biased;
            _ = ActiveLink::wait_closed(link.as_ref()) => return Ok(()),
            _ = lease.cancelled() => return Ok(()),
            result = async {
                quota.take(len, true).await?;
                out.send(raw).await
            } => result?,
        }
        metrics.record(len, true, true);
        if policy.responses == 0 || policy.timeout_ms == 0 {
            continue;
        }

        let mut credit = ((len + HEADER_BUDGET) * RESPONSE_MULTIPLIER).min(MAX_CREDIT);
        // 两个阶段共用同一份设备租约，直连的响应窗口由当前策略限制。
        let response_deadline =
            Instant::now() + Duration::from_millis(u64::from(policy.timeout_ms));
        let download = async {
            for _ in 0..policy.responses {
                let Some(bytes) = input.recv().await? else {
                    break;
                };
                if let Some(remaining) = credit.checked_sub(bytes.len() + HEADER_BUDGET) {
                    if !bandwidth.egress.try_acquire(bytes.len() as u64)
                        || !override_bandwidth.egress.try_acquire(bytes.len() as u64)
                    {
                        continue;
                    }
                    quota.take(bytes.len(), false).await?;
                    listener.send(bytes, flow).await?;
                    credit = remaining;
                    metrics.record(bytes.len(), true, false);
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let response = tokio::select! {
            biased;
            _ = ActiveLink::wait_closed(link.as_ref()) => return Ok(()),
            _ = lease.cancelled() => return Ok(()),
            result = timeout_at(response_deadline, download) => result,
        };
        if let Ok(result) = response {
            result?;
        }
    }
    Ok(())
}
