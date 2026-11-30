//! 原生 TCP 入口使用已发布的配置快照转发连接。

use super::Route;
use crate::relay::{FlowQuota, lifetime};
use anyhow::{Result, bail};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    time::{sleep, timeout},
};
use tunnel_protocol::Kind;
use tunnel_storage::SecurityProtocol;
use tunnel_transport as wire;

pub(super) async fn run(
    listener: TcpListener,
    mut route: watch::Receiver<Arc<Route>>,
    slots: Arc<Semaphore>,
) {
    loop {
        tokio::select! {
            biased;
            changed = route.changed() => if changed.is_err() { return; },
            accepted = listener.accept() => match accepted {
                Ok((tcp, peer)) => {
                    let current = route.borrow().clone();
                    if !current.allows_peer(peer.ip(), SecurityProtocol::Tcp) { continue; }
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) = forward(tcp, current).await {
                            tracing::debug!(%error, "原生 TCP 转发已结束");
                        }
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "原生 TCP 接入失败");
                    tokio::select! {
                        _ = sleep(Duration::from_millis(100)) => {},
                        changed = route.changed() => if changed.is_err() { return; },
                    }
                }
            },
        }
    }
}

async fn forward(tcp: TcpStream, route: Arc<Route>) -> Result<()> {
    let mut revoked = route.revoked.clone();
    tokio::select! {
        biased;
        _ = revoked.changed() => Ok(()),
        result = async {
            route.admit_user(tcp.peer_addr()?.ip()).await?;
            let quota = route.state.route_quota(&route.owner, &route.mapping.path).await;
            if let Some(reason) = quota.as_ref().and_then(|quota| quota.new_rejection()) {
                bail!(reason);
            }
            let quota = FlowQuota::new(quota.as_deref(), &route.state.db);
            wire::tune_tcp(&tcp);
            // 只使用已通过安全组检查的接入套接字地址。
            let addresses = if route.mapping.proxy_protocol.is_some() {
                Some((tcp.peer_addr()?, tcp.local_addr()?))
            } else {
                None
            };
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
                    wire::tcp_bridge_limited(bound.socket, tcp, bandwidth,
                        |len| metrics.record(len, false, true),
                        |len| metrics.record(len, false, false),
                        |len, upload| quota.take(len, upload),
                    ),
                ) => result?,
            }
        } => result,
    }
}
