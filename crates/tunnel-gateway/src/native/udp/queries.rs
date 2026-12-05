//! 一次请求对应独立工作连接，响应超时或取消后即释放。

use super::{HEADER_BUDGET, MAX_CREDIT, PacketSocket, RESPONSE_MULTIPLIER, Route, open_work};
use crate::relay::{FlowQuota, lifetime};
use anyhow::{Result, bail};
use std::time::Duration;
use tokio::{
    sync::mpsc,
    time::{Instant, timeout, timeout_at},
};
use tunnel_protocol::frame::Frame;
use tunnel_session::{ActiveLink, ActiveLinkKind, ActiveLinkMetadata};
use tunnel_storage::UdpPolicy;
use tunnel_transport::{self as wire, bandwidth::BandwidthLimiter, udp_packet::Flow};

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
        let provider = route.backends.provider(route, index);
        defaults.push(route.state.provider_bandwidth(provider).await);
    }
    let mut bandwidths: Vec<_> = defaults
        .iter()
        .map(|default| route.bandwidth.connection_with_defaults(Some(default)))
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
        let attribution = route.relay_traffic(member, bound.identity_generation).await;
        let bandwidth = &mut bandwidths[member];
        let now = Instant::now();
        let deadline = now + lifetime(bound.expires);
        if deadline == now {
            return Ok(());
        }
        let (mut out, mut input) = wire::split(bound.socket);
        let provider = route.backends.provider(route, member);
        let link = route.state.active_links.register(ActiveLinkMetadata {
            owner: route.owner.to_string(),
            path: route.mapping.path.clone(),
            kind: ActiveLinkKind::NativeUdp,
            transport: Some(bound.protocol),
            peer: Some(flow.peer),
            provider: Some(provider.into()),
            visitor: None,
            public_route: false,
            can_limit: true,
        });
        let limiter = BandwidthLimiter::default();
        let mut override_bandwidth =
            limiter.connection_with_override(None, link.as_ref().map(ActiveLink::bandwidth));
        if !override_bandwidth.ingress.try_acquire(len as u64) {
            continue;
        }
        let metrics = route.metrics(&attribution).with_link(link.as_ref());
        let _active = metrics.route.track_session();
        let _udp = metrics.account.track_udp();
        tokio::select! {
            biased;
            _ = ActiveLink::wait_closed(link.as_ref()) => return Ok(()),
            _ = bound.device_use.cancelled() => return Ok(()),
            result = timeout_at(deadline, async {
                quota.take(len, true).await?;
                wire::write_data(&mut out, raw).await
            }) => result??,
        }
        metrics.record(len, true, true);
        if policy.responses == 0 || policy.timeout_ms == 0 {
            continue;
        }

        let mut credit = ((len + HEADER_BUDGET) * RESPONSE_MULTIPLIER).min(MAX_CREDIT);
        // 写入和响应窗口共享工作连接截止时间，两个阶段不能重复使用证书剩余寿命。
        let response_deadline =
            (Instant::now() + Duration::from_millis(u64::from(policy.timeout_ms))).min(deadline);
        let download = async {
            for _ in 0..policy.responses {
                let Some(raw) = wire::read_data(&mut input).await? else {
                    break;
                };
                let Frame::Datagram(bytes) = Frame::decode(&raw)? else {
                    bail!("原生 UDP 入口收到不匹配的数据帧");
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
            Ok(())
        };
        let response = tokio::select! {
            biased;
            _ = ActiveLink::wait_closed(link.as_ref()) => return Ok(()),
            _ = bound.device_use.cancelled() => return Ok(()),
            result = timeout_at(response_deadline, download) => result,
        };
        if let Ok(result) = response {
            result?;
        }
    }
    Ok(())
}
