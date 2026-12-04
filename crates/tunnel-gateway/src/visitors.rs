//! 设备业务接入授权、工作连接申请及中继生命周期

use super::private_access::{VisitAuthorization, VisitRequest, authorize_visit, grant_deadline};
use super::relay::{FlowMetrics, FlowQuota, Mode, relay};
use super::work::UdpSessionRequired;
use super::{P2pIngress, ServerHooks, work::request_work_with_proxy};
use anyhow::Result;
use std::{net::IpAddr, sync::Arc};
use tunnel_protocol::{Response, managed_visitors, p2p::BackoffReason};
use tunnel_session::{DeviceUse, State, VisitorRoute};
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
    pub(super) source: IpAddr,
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
    } = selected;
    let selected_path = &mapping.path;
    let business_addresses = managed_life.business_addresses(request.peer);
    let primary_mapping = primary_watch
        .as_ref()
        .map(|(access, _)| access.mapping.clone());
    let require_udp_session = request.kind == managed_visitors::Kind::Sudp;
    if require_udp_session && !udp_session {
        drop(guard);
        return wire::send(
            &mut socket,
            &Response::Error {
                message: UdpSessionRequired.to_string(),
            },
        )
        .await;
    }
    let kind = request.transport();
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
                        && let Err(error) = hooks.admit_user(&state, &owner, primary.into(), source, Some(&device.id)).await
                    {
                        wire::send(&mut socket, &Response::Error { message: error.to_string() }).await?;
                        return Ok(None);
                    }
                    if let Err(error) = hooks.admit_user(&state, &owner, (&mapping).into(), source, Some(&device.id)).await {
                        wire::send(&mut socket, &Response::Error { message: error.to_string() }).await?;
                        return Ok(None);
                    }
                    let (provider, mode) = match request_work_with_proxy(
                        &state, &mapping, kind, udp_session, require_udp_session, business_addresses,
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
                    let attribution = state.history.relay_traffic(&owner, &mapping.provider, provider.identity_generation, selected_path).await;
                    let ready = if mode == Mode::UdpSession { Response::ReadyDatagrams } else { Response::Ready };
                    wire::send(&mut socket, &ready).await?;
                    Ok::<_, anyhow::Error>(Some((provider, mode, attribution)))
                } => result?,
            };
            let Some((provider, mode, attribution)) = prepared else { return Ok(()) };
            let metrics = FlowMetrics::new(&account, &traffic, &attribution);
            if let Some((p2p, attempt, fingerprint)) = fallback {
                p2p.relay_ready(attempt, &owner, path, &device.id, fingerprint);
            }
            if let Some((reason, generation, observed)) = p2p_backoff {
                observed.record_p2p_backoff(generation, reason);
            }
            tokio::select! {
                biased;
                _ = provider.device_use.cancelled() => Ok(()),
                result = relay(
                    metrics, quota, socket, provider.socket, mode, expires.min(provider.expires),
                    bandwidth.connection_with_defaults(bandwidth_defaults.as_deref()),
                ) => result,
            }
        } => result,
    }
}
