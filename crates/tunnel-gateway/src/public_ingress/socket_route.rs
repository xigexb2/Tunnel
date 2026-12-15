//! WebSocket 路由按精确入口匹配，并并行建立有界工作连接。

use super::{IngressPeer, PublicIngress, ResolvedRoute, work::tcp_mapping};
use crate::{
    direct::{Backend, direct_tcp, direct_udp},
    relay::FlowMetrics,
    request_work_with_proxy,
};
use anyhow::{Context, Result, ensure};
use futures_util::future::try_join_all;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{OwnedSemaphorePermit, mpsc, watch},
    time::timeout,
};
use tokio_tungstenite::tungstenite::Bytes;
use tunnel_protocol::{
    Kind,
    frame::{Frame, MAX_TCP, MAX_UDP},
    relay_protocol::RelayProtocol,
};
use tunnel_session::Traffic;
use tunnel_storage::{PublicKind, PublicRoute, PublicSocketProtocol, SERVER_PROVIDER};
use tunnel_transport as wire;

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(tunnel_protocol::IO_TIMEOUT_SECS);

pub(super) struct SocketSession {
    pub(super) targets: Vec<SocketTarget>,
    pub(super) revoked: watch::Receiver<()>,
    pub(super) permissions: watch::Receiver<()>,
    pub(super) route: PublicRoute,
    pub(super) state: Arc<tunnel_session::State>,
    pub(super) peer: SocketAddr,
}

pub(super) struct SocketTarget {
    bound: Backend<DirectSocket>,
    protocol: Kind,
    pub(super) provider: String,
    pub(super) account: Arc<Traffic>,
    pub(super) route: Arc<Traffic>,
    pub(super) attribution: Arc<Traffic>,
    _slot: OwnedSemaphorePermit,
}

enum DirectSocket {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

impl PublicIngress {
    pub(super) async fn select_socket(
        &self,
        kind: PublicKind,
        host: &str,
        path: &str,
        peer: IngressPeer,
    ) -> Result<Option<PublicRoute>> {
        let Some(route) = self
            .state
            .db
            .public_socket_route(host, kind, peer.actual_local_port, path)
            .await?
        else {
            return Ok(None);
        };
        ensure!(
            self.state
                .db
                .public_socket_ports_permitted(&route.owner, &route.config)
                .await?
                && self.permits(&route, peer).await?,
            crate::server_hooks::AccessRejection::rejected()
        );
        if kind == PublicKind::Wss {
            ensure!(
                self.state
                    .db
                    .public_domain(host)
                    .await?
                    .is_some_and(|domain| domain.owner == route.owner
                        && domain
                            .certificate
                            .is_some_and(|cert| cert.expires_at > tunnel_pki::now())),
                crate::server_hooks::AccessRejection::rejected()
            );
        }
        Ok(Some(route))
    }

    pub(super) async fn open_socket(&self, route: &ResolvedRoute) -> Result<SocketSession> {
        let guard = self.state.mapping_gate.read().await;
        let persisted = self
            .select_socket(route.config.kind, &route.host, &route.path, route.peer)
            .await?
            .context("WebSocket 路由已停止")?;
        ensure!(
            persisted.id == route.id && persisted.revision == route.revision,
            "WebSocket 路由已变更"
        );
        let path = route.runtime_path();
        let (mut revoked, traffic) = self.state.watch_route(&route.owner, &path).await;
        let permissions = self.endpoints.watch_socket_ports();
        drop(guard);
        self.hooks
            .admit_public(
                &self.state,
                &route.owner,
                &persisted.config,
                route.peer.source.ip(),
            )
            .await?;
        let account = self.state.traffic(&route.owner).await;
        let dial = persisted.config.targets.iter().map(|target| {
            let account = account.clone();
            let traffic = traffic.clone();
            let persisted = &persisted;
            let path = &path;
            async move {
                let slot = self
                    .work_slots
                    .clone()
                    .try_acquire_owned()
                    .context("公共入口中继已满")?;
                let protocol = match target.protocol {
                    PublicSocketProtocol::Tcp => Kind::Tcp,
                    PublicSocketProtocol::Udp => Kind::Udp,
                };
                let bound = if target.provider == SERVER_PROVIDER {
                    Backend::Direct(match protocol {
                        Kind::Tcp => DirectSocket::Tcp(direct_tcp(&target.target, None).await?),
                        Kind::Udp => DirectSocket::Udp(direct_udp(&target.target).await?),
                    })
                } else {
                    let mut mapping = tcp_mapping(persisted, (&target.provider, &target.target));
                    mapping.kind = protocol.name().into();
                    let (bound, _) =
                        request_work_with_proxy(&self.state, &mapping, protocol, None).await?;
                    Backend::Relay(Box::new(bound))
                };
                let attribution = self
                    .state
                    .history
                    .relay_traffic(&persisted.owner, &target.provider, bound.generation(), path)
                    .await;
                Ok::<_, anyhow::Error>(SocketTarget {
                    bound,
                    protocol,
                    provider: target.provider.clone(),
                    account,
                    route: traffic,
                    attribution,
                    _slot: slot,
                })
            }
        });
        let targets = tokio::select! {
            biased;
            _ = revoked.changed() => anyhow::bail!("WebSocket 路由访问权限已变更"),
            result = timeout(DIAL_TIMEOUT, try_join_all(dial)) => result.context("WebSocket 路由连接目标超时")??,
        };
        Ok(SocketSession {
            targets,
            revoked,
            permissions,
            route: persisted,
            state: self.state.clone(),
            peer: route.peer.source,
        })
    }
}

impl SocketTarget {
    pub(super) fn transport(&self) -> Option<RelayProtocol> {
        self.bound.transport()
    }

    pub(super) async fn forward(
        self,
        mut uploads: mpsc::Receiver<Bytes>,
        downloads: mpsc::Sender<Bytes>,
    ) -> Result<()> {
        let datagrams = self.protocol == Kind::Udp;
        let metrics = FlowMetrics::new(&self.account, &self.route, &self.attribution);
        let _active = self.route.track_session();
        let _udp = datagrams.then(|| self.account.track_udp());
        let bound = match self.bound {
            Backend::Direct(socket) => return socket.forward(uploads, downloads, metrics).await,
            Backend::Relay(bound) => *bound,
        };
        let (mut output, mut input) = wire::split(bound.socket);
        let upload = async {
            while let Some(bytes) = uploads.recv().await {
                if datagrams {
                    wire::write_data(&mut output, Frame::Datagram(&bytes).encode()).await?;
                    metrics.record(bytes.len(), true, true);
                } else {
                    for part in bytes.chunks(MAX_TCP) {
                        wire::write_data(&mut output, Frame::Tcp(part).encode()).await?;
                        metrics.record(part.len(), false, true);
                    }
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let download = async {
            while let Some(raw) = wire::read_data(&mut input).await? {
                let bytes = match (datagrams, Frame::decode(&raw)?) {
                    (true, Frame::Datagram(bytes)) | (false, Frame::Tcp(bytes)) => bytes,
                    (false, Frame::HalfClose) => break,
                    _ => anyhow::bail!("工作连接数据类型与目标协议不符"),
                };
                downloads
                    .send(raw.slice(1..))
                    .await
                    .context("WebSocket 路由连接已结束")?;
                metrics.record(bytes.len(), datagrams, false);
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            biased;
            _ = bound.device_use.cancelled() => Ok(()),
            _ = tokio::time::sleep(crate::relay::lifetime(bound.expires)) => Ok(()),
            result = upload => result,
            result = download => result,
        }
    }
}

impl DirectSocket {
    /// 复用上层有界收发队列。TCP 按字节流切片，UDP 每条消息对应一个完整数据报。
    async fn forward(
        mut self,
        mut uploads: mpsc::Receiver<Bytes>,
        downloads: mpsc::Sender<Bytes>,
        metrics: FlowMetrics<'_>,
    ) -> Result<()> {
        match &mut self {
            Self::Tcp(stream) => {
                let (mut read, mut write) = stream.split();
                let upload = async {
                    while let Some(bytes) = uploads.recv().await {
                        timeout(WRITE_TIMEOUT, write.write_all(&bytes)).await??;
                        metrics.record(bytes.len(), false, true);
                    }
                    Ok(())
                };
                let download = async {
                    let mut buf = vec![0; MAX_TCP];
                    loop {
                        let size = read.read(&mut buf).await?;
                        if size == 0 {
                            return Ok(());
                        }
                        downloads
                            .send(Bytes::copy_from_slice(&buf[..size]))
                            .await
                            .context("WebSocket 路由连接已结束")?;
                        metrics.record(size, false, false);
                    }
                };
                tokio::select! {
                    result = upload => result,
                    result = download => result,
                }
            }
            Self::Udp(socket) => {
                let upload = async {
                    while let Some(bytes) = uploads.recv().await {
                        ensure!(bytes.len() <= MAX_UDP, "WebSocket 消息超过 UDP 数据报上限");
                        let sent = timeout(WRITE_TIMEOUT, socket.send(&bytes)).await??;
                        ensure!(sent == bytes.len(), "UDP 数据报未完整发送");
                        metrics.record(sent, true, true);
                    }
                    Ok(())
                };
                let download = async {
                    // 多留一个字节以识别超限数据报，长度为零仍是合法消息。
                    let mut buf = vec![0; MAX_UDP + 1];
                    loop {
                        let size = socket.recv(&mut buf).await?;
                        ensure!(size <= MAX_UDP, "UDP 回包超过 WebSocket 消息上限");
                        downloads
                            .send(Bytes::copy_from_slice(&buf[..size]))
                            .await
                            .context("WebSocket 路由连接已结束")?;
                        metrics.record(size, true, false);
                    }
                };
                tokio::select! {
                    result = upload => result,
                    result = download => result,
                }
            }
        }
    }
}
