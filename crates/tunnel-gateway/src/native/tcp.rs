//! 原生 TCP 入口使用已发布的配置快照转发连接。

use super::Route;
use crate::relay::{FlowQuota, lifetime};
use anyhow::{Result, bail};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use tunnel_protocol::Kind;
use tunnel_storage::SecurityProtocol;
use tunnel_transport as wire;

pub(super) async fn run(
    listener: TcpListener,
    mut route: watch::Receiver<Arc<Route>>,
    slots: Arc<Semaphore>,
    trusted_proxies: crate::TrustedProxyPeers,
) {
    let (shutdown, stopped) = watch::channel(());
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed = route.changed() => if changed.is_err() { break; },
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "原生 TCP 会话任务异常退出");
            },
            accepted = listener.accept() => match accepted {
                Ok((tcp, peer)) => {
                    let current = route.borrow().clone();
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                    let trusted = trusted_proxies.clone();
                    let stopped = stopped.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = forward(tcp, current, peer, &trusted, stopped).await {
                            tracing::debug!(%error, "原生 TCP 转发已结束");
                        }
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "原生 TCP 接入失败");
                    tokio::select! {
                        _ = sleep(Duration::from_millis(100)) => {},
                        changed = route.changed() => if changed.is_err() { break; },
                    }
                }
            },
        }
    }
    drop(listener);
    drop(shutdown);
    // 释放监听后等待这条入口上的会话关闭，确保管理响应只在原端口释放后返回。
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
) -> Result<()> {
    let mut revoked = route.revoked.clone();
    tokio::select! {
        biased;
        _ = stopped.changed() => wire::reset_tcp_on_drop(&tcp).map_err(Into::into),
        _ = revoked.changed() => wire::reset_tcp_on_drop(&tcp).map_err(Into::into),
        result = async {
            let (source, destination) = trusted.connection_addresses(&mut tcp, peer).await?;
            if !route.allows_peer(source.ip(), SecurityProtocol::Tcp) {
                return Ok(());
            }
            route.admit_user(source.ip()).await?;
            let quota = route.state.route_quota(&route.owner, &route.mapping.path).await;
            if let Some(reason) = quota.as_ref().and_then(|quota| quota.new_rejection()) {
                bail!(reason);
            }
            let quota = FlowQuota::new(quota.as_deref(), &route.state.db);
            wire::tune_tcp(&tcp);
            let addresses = route.mapping.proxy_protocol.map(|_| (source, destination));
            let (bound, member) = route.backends.dial(&route, Kind::Tcp, addresses, None).await
                .inspect_err(|_| route.traffic.record_failed_attempt())?;
            let provider = route.backends.provider(&route, member);
            // 设备报表归属本次实际提供端。
            let device_traffic = if provider == route.mapping.provider {
                route.device_traffic.clone()
            } else {
                route.state.history.device_traffic(&route.owner, provider).await
            };
            let defaults = route.state.provider_bandwidth(provider).await;
            let bandwidth = route.bandwidth.connection_with_defaults(Some(&defaults));
            let metrics = route.metrics(&device_traffic);
            let _active = metrics.route.track_session();
            tokio::select! {
                biased;
                _ = bound.device_use.cancelled() => Ok(()),
                result = timeout(
                    lifetime(bound.expires),
                    wire::tcp_bridge_limited(bound.socket, &mut tcp, bandwidth,
                        |len| metrics.record(len, false, true),
                        |len| metrics.record(len, false, false),
                        |len, upload| quota.take(len, upload),
                    ),
                ) => result?,
            }
        } => result,
    }
}
