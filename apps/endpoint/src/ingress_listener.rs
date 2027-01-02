//! Endpoint 本地监听句柄。

use anyhow::{Context, Result};
use std::sync::Arc;
use tokio::{
    net::TcpListener,
    sync::watch,
    task::{JoinHandle, JoinSet},
};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::endpoint_ingress::{Kind, Route};

use super::{ingress_http3, ingress_quic, ingress_stream, ingress_udp};
use crate::security;

const MAX_CONNECTIONS: usize = 4096;

pub(super) struct ListenerHandle {
    pub(super) id: uuid::Uuid,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl ListenerHandle {
    pub(super) fn from_parts(
        id: uuid::Uuid,
        stop: tokio::sync::oneshot::Sender<()>,
        task: JoinHandle<()>,
    ) -> Self {
        Self {
            id,
            stop: Some(stop),
            task: Some(task),
        }
    }

    pub(super) async fn bind(
        route: Route,
        grant: uuid::Uuid,
        gateway_endpoint: String,
        identity: watch::Receiver<Arc<ActiveIdentity>>,
    ) -> Result<Self> {
        // HTTP/3 和 QUIC 使用独立的 QUIC 监听器，不能把握手包当成裸 UDP。
        // TLS-UDP 需要 DTLS 记录层，仓库没有可复用的 DTLS 实现，必须明确拒绝。
        if matches!(route.kind, Kind::Http3 | Kind::Quic) {
            return if route.kind == Kind::Http3 {
                ingress_http3::bind(route, grant, gateway_endpoint, identity).await
            } else {
                ingress_quic::bind(route, grant, gateway_endpoint, identity).await
            };
        }
        if route.kind == Kind::TlsUdp {
            anyhow::bail!("Endpoint TLS-UDP 需要 DTLS 记录层，当前配置不支持");
        }
        if ingress_udp::is_datagram(route.kind) {
            let listener = tokio::net::UdpSocket::bind(route.listen)
                .await
                .with_context(|| format!("绑定 Endpoint 入口 {}", route.listen))?;
            let endpoint_security =
                security::EndpointSecurity::new(route.kind, route.security.as_ref())?;
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let id = route.id;
            let task = tokio::spawn(async move {
                if let Err(error) = ingress_udp::serve(
                    listener,
                    route,
                    grant,
                    gateway_endpoint,
                    identity,
                    endpoint_security,
                    stopped,
                )
                .await
                {
                    tracing::warn!(%error, "Endpoint UDP 入口监听退出");
                }
            });
            return Ok(Self {
                id,
                stop: Some(stop),
                task: Some(task),
            });
        }
        let listener = TcpListener::bind(route.listen)
            .await
            .with_context(|| format!("绑定 Endpoint 入口 {}", route.listen))?;
        let endpoint_security =
            security::EndpointSecurity::new(route.kind, route.security.as_ref())?;
        let tls = match route.kind {
            Kind::Tls | Kind::Https | Kind::Wss => {
                Some(ingress_stream::build_tls(route.security.as_ref())?)
            }
            Kind::Tcp | Kind::Http | Kind::Ws => None,
            Kind::Udp | Kind::TlsUdp | Kind::Http3 | Kind::Quic => {
                anyhow::bail!("Endpoint 数据报入口必须使用 UDP 监听")
            }
        };
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let id = route.id;
        let task = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { break };
                        if !endpoint_security.allows(peer, route.listen.port()) || jobs.len() >= MAX_CONNECTIONS { continue; }
                        let route = route.clone(); let tls = tls.clone(); let endpoint = gateway_endpoint.clone(); let id = identity.clone(); let endpoint_security = endpoint_security.clone();
                        jobs.spawn(async move {
                            if let Err(error) = ingress_stream::serve_connection(
                                stream,
                                peer,
                                tls,
                                route,
                                grant,
                                endpoint,
                                id,
                                endpoint_security,
                            )
                            .await
                            {
                                tracing::debug!(%peer, %error, "Endpoint 入口连接结束");
                            }
                        });
                    }
                    Some(_) = jobs.join_next() => {}
                }
            }
            jobs.abort_all();
            while jobs.join_next().await.is_some() {}
        });
        Ok(Self {
            id,
            stop: Some(stop),
            task: Some(task),
        })
    }

    pub(super) async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        // 原子替换过程中任一监听绑定失败时，候选句柄会提前析构。
        // 必须同时停止监听任务，避免遗留端口、任务和连接预算。
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}
