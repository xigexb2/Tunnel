//! 设备业务接入授权、工作连接申请及中继生命周期

use super::private_access::{VisitAuthorization, VisitRequest, authorize_visit, grant_deadline};
use super::relay::{FlowMetrics, FlowQuota, Mode, relay};
use super::work::UdpSessionRequired;
use super::{P2pIngress, ServerHooks, work::request_work_with_proxy};
use anyhow::Result;
use std::{net::SocketAddr, sync::Arc};
use tunnel_protocol::{Kind, Response, p2p::BackoffReason};
use tunnel_session::{
    ActiveLink, ActiveLinkKind, ActiveLinkMetadata, DeviceUse, State, VisitorRoute,
};
use tunnel_storage::{Client, Mapping};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

mod xtcp_fallback;

pub(super) struct VisitOptions<'a> {
    pub(super) request: VisitRequest,
    pub(super) hooks: &'a ServerHooks,
    pub(super) expires: i64,
    pub(super) certificate: &'a str,
    pub(super) device_use: DeviceUse,
    pub(super) udp_session: bool,
    pub(super) source: SocketAddr,
    pub(super) local_port: u16,
    pub(super) fallback: Option<(&'a P2pIngress, Uuid, &'a str)>,
    pub(super) p2p_backoff: Option<BackoffReason>,
    pub(super) expected: Option<VisitRevision>,
}

pub(super) struct VisitRevision {
    pub(super) mapping: Mapping,
    pub(super) owner: String,
    pub(super) route: VisitorRoute,
}

pub(super) async fn visit(
    state: Arc<State>,
    mut socket: Socket,
    device: Client,
    path: &str,
    options: VisitOptions<'_>,
) -> Result<()> {
    let VisitOptions {
        request,
        hooks,
        expires,
        certificate,
        udp_session,
        source,
        local_port,
        device_use,
        fallback,
        p2p_backoff,
        expected,
    } = options;
    let guard = state.mapping_gate.read().await;
    let primary = match authorize_visit(
        &state,
        (&device, certificate),
        path,
        &request,
        source,
        local_port,
    )
    .await?
    {
        Ok(route) => route,
        Err(message) => {
            drop(guard);
            return wire::send(
                &mut socket,
                &Response::Error {
                    message: message.into(),
                },
            )
            .await;
        }
    };
    if expected.is_some_and(|expected| {
        expected.owner != primary.owner
            || expected.mapping != primary.mapping
            || !expected.route.is_current()
    }) {
        drop(guard);
        return wire::send(
            &mut socket,
            &Response::Error {
                message: "映射已变更，请重新建立业务会话".into(),
            },
        )
        .await;
    }
    let backup = xtcp_fallback::select(
        &state,
        (&device, certificate),
        (source, local_port),
        (&primary, &request),
    )
    .await?;
    let (selected, mut primary_watch, primary_traffic) = match backup {
        Some(backup) => {
            let (route, traffic) = state
                .watch_visitor_route(&primary.owner, path, &device.id)
                .await;
            (backup, Some((primary, route)), Some(traffic))
        }
        None => (primary, None, None),
    };
    let VisitAuthorization {
        mapping,
        owner,
        grant_expiry,
        managed_life,
        security_rule,
    } = selected;
    // Endpoint 自身作为访问端接入时，当前连接一定经过 Server 中继到目标 Client。
    // 先读取登记状态再写入活动链路，避免普通 Client 伪装成 Endpoint 污染路径统计。
    let ingress_endpoint = state
        .db
        .endpoint_is_enabled(&device.id)
        .await?
        .then(|| device.id.clone());
    let selected_path = &mapping.path;
    let business_addresses = managed_life.business_addresses(request.peer);
    let primary_mapping = primary_watch
        .as_ref()
        .map(|(access, _)| access.mapping.clone());
    let kind = request.transport();
    if kind == Kind::Udp && !udp_session {
        drop(guard);
        return wire::send(
            &mut socket,
            &Response::Error {
                message: UdpSessionRequired.to_string(),
            },
        )
        .await;
    }
    let (mut route, traffic) = state
        .watch_visitor_route(&owner, selected_path, &device.id)
        .await;
    let mut admission = route.admission();
    let p2p_backoff = p2p_backoff.map(|reason| {
        // 使用备用映射转发时，直连退避仍属于原 XTCP 映射。
        let observed = primary_traffic.as_ref().unwrap_or(&traffic);
        (reason, observed.p2p_path_generation(), observed)
    });
    let bandwidth = state.route_bandwidth(&owner, selected_path).await;
    let quota = state.route_quota(&owner, selected_path).await;
    drop(guard);
    if let Some(message) = quota.as_ref().and_then(|quota| quota.new_rejection()) {
        return wire::send(
            &mut socket,
            &Response::Error {
                message: message.into(),
            },
        )
        .await;
    }
    let quota = FlowQuota::new(quota.as_deref(), &state.db);
    let bandwidth_defaults = if mapping.kind == "xtcp" {
        None
    } else {
        Some(state.provider_bandwidth(&mapping.provider).await)
    };
    let account = state.traffic(&owner).await;
    tokio::select! {
        biased;
        _ = route.cancelled() => Ok(()),
        _ = device_use.cancelled() => Ok(()),
        _ = grant_deadline(grant_expiry) => Ok(()),
        _ = managed_life.cancelled() => Ok(()),
        _ = xtcp_fallback::cancelled(primary_watch.take()) => Ok(()),
        result = async {
            let prepared = tokio::select! {
                biased;
                _ = admission.changed() => return Ok(()),
                result = async {
                    if let Some(primary) = &primary_mapping
                        && let Err(error) = hooks.admit_user(&state, &owner, primary.into(), source.ip(), Some(&device.id)).await
                    {
                        wire::send(&mut socket, &Response::Error { message: error.to_string() }).await?;
                        return Ok(None);
                    }
                    if let Err(error) = hooks.admit_user(&state, &owner, (&mapping).into(), source.ip(), Some(&device.id)).await {
                        wire::send(&mut socket, &Response::Error { message: error.to_string() }).await?;
                        return Ok(None);
                    }
                    let (provider, mode) = match request_work_with_proxy(
                        &state, &mapping, kind, business_addresses,
                    ).await {
                        Ok(value) => value,
                        Err(error) => {
                            traffic.record_failed_attempt();
                            tracing::debug!(%error, "无法准备工作连接");
                            let message = error.downcast_ref::<UdpSessionRequired>()
                                .map_or_else(|| "内网目标当前不可用".into(), ToString::to_string);
                            wire::send(&mut socket, &Response::Error { message }).await?;
                            return Ok(None);
                        }
                    };
                    let attribution = state
                        .history
                        .relay_traffic_at(
                            &owner,
                            &mapping.provider,
                            provider.identity_generation,
                            selected_path,
                            ingress_endpoint.as_deref(),
                        )
                        .await;
                    let ready = if mode == Mode::UdpSession { Response::ReadyDatagrams } else { Response::Ready };
                    wire::send(&mut socket, &ready).await?;
                    Ok::<_, anyhow::Error>(Some((provider, mode, attribution)))
                } => result?,
            };
            let Some((provider, mode, attribution)) = prepared else { return Ok(()) };
            let link_path = primary_mapping.as_ref().map_or(selected_path, |primary| &primary.path);
            let link_kind = match request.kind {
                tunnel_protocol::managed_visitors::Kind::Xtcp => ActiveLinkKind::XtcpRelay,
                tunnel_protocol::managed_visitors::Kind::Sudp => ActiveLinkKind::Sudp,
                tunnel_protocol::managed_visitors::Kind::Stcp => ActiveLinkKind::Stcp,
                tunnel_protocol::managed_visitors::Kind::Udp => ActiveLinkKind::NativeUdp,
                tunnel_protocol::managed_visitors::Kind::Tcp => ActiveLinkKind::NativeTcp,
            };
            let link = state.active_links.register(ActiveLinkMetadata {
                owner: owner.clone(),
                path: link_path.clone(),
                kind: link_kind,
                transport: Some(provider.protocol),
                peer: business_addresses.map(|(remote, _)| remote).or(request.peer),
                provider: Some(mapping.provider.clone()),
                visitor: Some(device.id.clone()),
                target: Some(mapping.target.clone()),
                security_rule,
                public_route: false,
                endpoint_id: ingress_endpoint.clone(),
                endpoint_path: ingress_endpoint.as_ref().map(|_| link_path.clone()),
                can_limit: true,
            });
            link.as_ref().map(ActiveLink::establish);
            // 该会话已经通过 Endpoint 的认证控制连接进入 Server，业务字节随后
            // 由 Server 交给目标 Client。只有具备 Endpoint 登记身份的链路才记录
            // ServerRelay，直连路径由后续可信协商回执覆盖。
            if let Some(link) = &link {
                let _ = link.set_endpoint_route(tunnel_session::EndpointRouteMode::ServerRelay);
            }
            let metrics = FlowMetrics::new(&account, &traffic, &attribution).with_link(link.as_ref());
            if let Some((p2p, attempt, fingerprint)) = fallback {
                p2p.relay_ready(attempt, &owner, path, &device.id, fingerprint);
            }
            if let Some((reason, generation, observed)) = p2p_backoff {
                observed.record_p2p_backoff(generation, reason);
            }
            tokio::select! {
                biased;
                _ = ActiveLink::wait_closed(link.as_ref()) => Ok(()),
                _ = provider.device_use.cancelled() => Ok(()),
                result = relay(
                    metrics, quota, socket, provider.socket, mode, expires.min(provider.expires),
                    bandwidth.connection_with_override(
                        bandwidth_defaults.as_deref(),
                        link.as_ref().map(ActiveLink::bandwidth),
                    ),
                ) => result,
            }
        } => result,
    }
}
