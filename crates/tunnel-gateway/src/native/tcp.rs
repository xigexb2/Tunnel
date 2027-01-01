//! 原生 TCP 入口使用已发布的配置快照转发连接。

use super::Route;
use crate::{
    admission,
    direct::{Backend, direct_bridge},
    relay::{FlowQuota, lifetime},
};
use anyhow::{Result, bail};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, oneshot, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout, timeout_at},
};
use tunnel_session::{ActiveLink, ActiveLinkKind, ActiveLinkMetadata};
use tunnel_storage::SecurityProtocol;
use tunnel_transport as wire;

pub(super) async fn run(
    listener: TcpListener,
    mut route: watch::Receiver<Arc<Route>>,
    slots: Arc<Semaphore>,
    trusted_proxies: crate::TrustedProxyPeers,
    mut drain: oneshot::Receiver<oneshot::Sender<()>>,
) {
    let (shutdown, stopped) = watch::channel(());
    let mut tasks = JoinSet::new();
    let released = loop {
        tokio::select! {
            biased;
            request = &mut drain => break request.ok(),
            changed = route.changed() => if changed.is_err() { break None; },
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "原生 TCP 会话任务异常退出");
            },
            accepted = wire::accept_tcp(&listener) => match accepted {
                Ok((tcp, peer)) => {
                    let current = route.borrow().clone();
                    let deadline = Instant::now() + Duration::from_secs(current.mapping.first_data_timeout_secs.into());
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                    let trusted = trusted_proxies.clone();
                    let stopped = stopped.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = forward(tcp, current, peer, &trusted, stopped, deadline).await {
                            tracing::debug!(%error, "原生 TCP 转发已结束");
                        }
                    });
                }
                Err(error) => {
                    tracing::warn!(runtime_event = "ingress.tcp_accept_failed", %error, "原生 TCP 接入失败");
                    tokio::select! {
                        request = &mut drain => break request.ok(),
                        _ = sleep(Duration::from_millis(100)) => {},
                        changed = route.changed() => if changed.is_err() { break None; },
                    }
                }
            },
        }
    };
    drop(listener);
    drop(route);
    if let Some(released) = released {
        let _ = released.send(());
    } else {
        shutdown.send_replace(());
    }
    // 强制停用等待会话退出，排空时运行任务保留原会话直到自然结束或到期。
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result {
            tracing::error!(%error, "回收原生 TCP 会话失败");
        }
    }
}

async fn forward(
    mut tcp: TcpStream,
    route: Arc<Route>,
    peer: SocketAddr,
    trusted: &crate::TrustedProxyPeers,
    mut stopped: watch::Receiver<()>,
    deadline: Instant,
) -> Result<()> {
    let mut revoked = route.revoked.clone();
    let mut admission = route.admission.clone();
    let first = route.mapping.server_speaks_first.then_some(deadline);
    tokio::select! {
        biased;
        _ = stopped.changed() => wire::reset_tcp_on_drop(&tcp).map_err(Into::into),
        _ = revoked.changed() => wire::reset_tcp_on_drop(&tcp).map_err(Into::into),
        result = async {
            let (bound, member, quota, source, security_rule, connection_lease, prefix) = tokio::select! {
                biased;
                _ = admission.changed() => return Ok(()),
                result = async {
                    let (source, destination) = timeout_at(deadline, trusted.connection_addresses(&mut tcp, peer)).await??;
                    let decision = route.decision(source, SecurityProtocol::Tcp);
                    let (allowed, rule) = route.log_decision(source, SecurityProtocol::Tcp, decision.as_ref());
                    if !allowed {
                        route.state.active_links.record_blocked(
                            ActiveLinkMetadata {
                                owner: route.owner.to_string(),
                                path: route.mapping.path.clone(),
                                kind: ActiveLinkKind::NativeTcp,
                                transport: None,
                                peer: Some(source),
                                provider: None,
                                visitor: None,
                                target: Some(route.mapping.target.clone()),
                                security_rule: None,
                                public_route: false,
                    endpoint_id: None,
                    endpoint_path: None,
                                can_limit: true,
                            },
                            rule.map(|index| format!("index:{index}")),
                        );
                        return Ok::<_, anyhow::Error>(None);
                    }
                    let connection_lease = route
                        .connection_quota
                        .try_acquire(source.ip())
                        .ok_or_else(|| anyhow::anyhow!("映射连接或来源配额已满"))?;
                    let prefix = timeout_at(deadline, admission::read_tcp(&mut tcp, &route.mapping)).await??;
                    let (bound, member, quota) = admission::during_setup(&tcp, first, async {
                        route.admit_user(source.ip()).await?;
                        let quota = route.state.route_quota(&route.owner, &route.mapping.path).await;
                        if let Some(reason) = quota.as_ref().and_then(|quota| quota.new_rejection()) {
                            bail!(reason);
                        }
                        wire::tune_tcp(&tcp);
                        let addresses = Some((source, destination));
                        let (bound, member) = route.backends.dial::<TcpStream>(&route, addresses, None).await
                            .inspect_err(|_| route.traffic.record_failed_attempt())?;
                        Ok((bound, member, quota))
                    }).await?;
                    Ok(Some((bound, member, quota, source, rule, connection_lease, prefix)))
                } => match result? { Some(accepted) => accepted, None => return Ok(()) },
            };
            let quota = FlowQuota::new(quota.as_deref(), &route.state.db);
            let _connection_lease = connection_lease;
            let provider = route.backends.provider(&route, member);
            let generation = bound.generation();
            let (attribution, defaults) = admission::during_setup(&tcp, first, async {
                let attribution = route.relay_traffic(member, generation).await;
                Ok((attribution, route.provider_limits(member).await))
            }).await?;
            let link = route.state.active_links.register(ActiveLinkMetadata {
                owner: route.owner.to_string(),
                path: route.mapping.path.clone(),
                kind: ActiveLinkKind::NativeTcp,
                transport: bound.transport(),
                peer: Some(source),
                provider: Some(provider.into()),
                visitor: None,
                target: Some(route.mapping.target.clone()),
                security_rule: security_rule.map(|index| format!("index:{index}")),
                public_route: false,
                    endpoint_id: None,
                    endpoint_path: None,
                can_limit: true,
            });
            link.as_ref().map(ActiveLink::establish);
            let bandwidth = route.bandwidth.connection_with_override(
                defaults.as_deref(),
                link.as_ref().map(ActiveLink::bandwidth),
            );
            let metrics = route.metrics(&attribution).with_link(link.as_ref());
            let _active = metrics.route.track_session();
            tokio::select! {
                biased;
                _ = ActiveLink::wait_closed(link.as_ref()) => wire::reset_tcp_on_drop(&tcp).map_err(Into::into),
                result = async {
                    let (reader, writer) = admission::replay(&mut tcp, prefix, first);
                    match bound {
                        Backend::Direct(socket) => {
                            let local = tokio::io::join(reader, writer);
                            direct_bridge(local, socket, metrics, bandwidth,
                                Some((quota, route.mapping.target_idle_ms))).await
                        }
                        Backend::Relay(bound) => {
                            let bound = *bound;
                            tokio::select! {
                            biased;
                            _ = bound.device_use.cancelled() => Ok(()),
                            result = timeout(
                                lifetime(bound.expires),
                                wire::tcp_bridge_limited(bound.socket, reader, writer, bandwidth,
                                    |len| metrics.record(len, false, true),
                                    |len| metrics.record(len, false, false),
                                    |len, upload| quota.take(len, upload),
                                ),
                            ) => result?,
                            }
                        },
                    }
                } => result,
            }
        } => result,
    }
}
