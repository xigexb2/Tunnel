//! 有界字节流桥与业务路由共同释放中继资源

use super::{PublicIngress, ResolvedRoute};
use crate::{
    direct::{Backend, direct_tcp},
    relay::FlowMetrics,
    request_work_with_proxy,
    server_hooks::HookHeaders,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    future::pending,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex},
    net::TcpStream,
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout_at},
};
use tunnel_protocol::{Kind, relay_protocol::RelayProtocol};
use tunnel_session::{ActiveLink, ActiveLinkKind, ActiveLinkMetadata};
use tunnel_storage::{Mapping, PublicRoute, SERVER_PROVIDER, WebOrigin};
use tunnel_transport::bandwidth::BandwidthLimiter;

mod backend;

const PIPE_CAPACITY: usize = 16 * 1024;
const GROUP_DIAL_BUDGET: Duration = Duration::from_secs(8);
const GROUP_ATTEMPT_CAP: Duration = Duration::from_secs(2);
const HTTP_CLOSE_GRACE: Duration = Duration::from_secs(2);

impl PublicIngress {
    /// 等待直连成功或已认证提供端确认目标可用，再把字节流交给公共入口。
    pub(super) async fn open_tcp(
        &self,
        route: &ResolvedRoute,
        kind: ActiveLinkKind,
    ) -> Result<PublicStream> {
        let slot = self
            .work_slots
            .clone()
            .try_acquire_owned()
            .context("公共入口中继已满")?;
        let guard = self.state.mapping_gate.read().await;
        let persisted = self
            .select(
                route.config.kind,
                &route.host,
                &route.path,
                route.user.as_deref(),
                route.peer,
            )
            .await?
            .context("公共路由不可用或来源不在安全组允许范围内")?;
        ensure!(
            persisted.id == route.id && persisted.revision == route.revision,
            "公共路由配置已变更"
        );
        // 地址取自已完成路由授权的接入套接字。
        let addresses = persisted
            .config
            .proxy_protocol
            .map(|_| (route.peer.source, route.peer.destination));
        let path = route.runtime_path();
        let (mut revoked, traffic) = self.state.watch_route(&route.owner, &path).await;
        drop(guard);
        let account = self.state.traffic(&route.owner).await;
        let (bound, index, origin, hook_headers) = tokio::select! {
            biased;
            _ = revoked.changed() => bail!("公共路由访问权限已变更"),
            result = async {
                let hook_headers = self.hooks.admit_public(
                    &self.state,
                    &route.owner,
                    &persisted.config,
                    route.peer.source.ip(),
                ).await?;
                let candidates = if persisted.config.backends.is_empty()
                    || persisted.config.members().all(|(provider, _)| provider == SERVER_PROVIDER)
                {
                    self.endpoints.candidates(&persisted, |_| true)
                } else {
                    let controls = self.state.controls.lock().await;
                    self.endpoints
                        .candidates(&persisted, |provider| provider == SERVER_PROVIDER || controls.contains_key(provider))
                };
                ensure!(!candidates.is_empty(), "公共路由没有可用目标");
                let (bound, index, origin) = self.dial_candidates(&persisted, &candidates, addresses).await?;
                Ok::<_, anyhow::Error>((bound, index, origin, hook_headers))
            } => {
                result.inspect_err(|_| traffic.record_failed_attempt())?
            }
        };
        let provider = persisted.config.member(index).0;
        let security_rule = self
            .state
            .db
            .route_access(&route.owner, &path)
            .await?
            .and_then(|access| {
                let (_, rule) = access.decision_for(
                    route.peer.source.ip(),
                    Some(route.peer.protocol),
                    Some(route.peer.actual_local_port),
                );
                rule.map(|index| format!("index:{index}"))
            });
        let attribution = self
            .state
            .history
            .relay_traffic(&route.owner, provider, bound.generation(), &path)
            .await;
        let link = self.state.active_links.register(ActiveLinkMetadata {
            owner: route.owner.clone(),
            path,
            kind,
            transport: bound.transport(),
            peer: Some(route.peer.source),
            provider: Some(provider.into()),
            visitor: None,
            target: None,
            security_rule,
            public_route: true,
            can_limit: true,
        });
        let activity = link.as_ref().map(ActiveLink::id);
        link.as_ref().map(ActiveLink::establish);
        let (stream, bridge) = duplex(PIPE_CAPACITY);
        let (complete, completion) = oneshot::channel();
        let close_peer = bound.transport() == Some(RelayProtocol::Kcp);
        let ingress_revocation = PublicRevocation {
            route: revoked.clone(),
            link: link.as_ref().map(ActiveLink::subscribe_close),
        };
        let task = tokio::spawn(async move {
            let _slot = slot;
            let _active = traffic.track_session();
            let metrics =
                FlowMetrics::new(&account, &traffic, &attribution).with_link(link.as_ref());
            let limiter = BandwidthLimiter::default();
            let bandwidth =
                limiter.connection_with_override(None, link.as_ref().map(ActiveLink::bandwidth));
            let stop = async {
                tokio::select! {
                    _ = ActiveLink::wait_closed(link.as_ref()) => {}
                    _ = revoked.changed() => {}
                    _ = async {
                        if let Ok(WorkEnd::Drain) = completion.await {
                            sleep(HTTP_CLOSE_GRACE).await;
                        }
                    } => {}
                }
            };
            if let Err(error) = bound.bridge(bridge, metrics, bandwidth, stop).await {
                tracing::debug!(%error, "公共业务连接已结束");
            }
        });
        Ok(PublicStream {
            activity,
            member: index,
            stream,
            origin,
            task: Some(PublicWorkTask {
                task,
                complete: Some(complete),
                close_peer,
            }),
            revoked: ingress_revocation,
            hook_headers,
        })
    }

    async fn dial_candidates(
        &self,
        route: &PublicRoute,
        candidates: &[usize],
        addresses: Option<(SocketAddr, SocketAddr)>,
    ) -> Result<(Backend<TcpStream>, usize, WebOrigin)> {
        if route.config.backends.is_empty() {
            return self.dial_member(route, 0, addresses).await;
        }
        let limit = Instant::now() + GROUP_DIAL_BUDGET;
        for (position, &index) in candidates.iter().enumerate() {
            let now = Instant::now();
            if now >= limit {
                break;
            }
            let left = (candidates.len() - position) as u32;
            let deadline = if left == 1 {
                limit
            } else {
                // 为后续成员保留连接时间，单个停滞目标无法耗尽整组预算。
                now + ((limit - now) / left).min(GROUP_ATTEMPT_CAP)
            };
            // 只在工作连接建立前尝试下一成员，任何业务字节均不会重放。
            if let Ok(Ok(member)) =
                timeout_at(deadline, self.dial_member(route, index, addresses)).await
            {
                return Ok(member);
            }
        }
        bail!("公共路由所有可用目标连接均失败")
    }

    async fn dial_member(
        &self,
        route: &PublicRoute,
        index: usize,
        addresses: Option<(SocketAddr, SocketAddr)>,
    ) -> Result<(Backend<TcpStream>, usize, WebOrigin)> {
        let (provider, target) = route.config.member(index);
        let origin = WebOrigin::parse(target)?;
        if provider == SERVER_PROVIDER {
            let proxy = route
                .config
                .proxy_protocol
                .zip(addresses)
                .map(|(version, (source, destination))| (version, source, destination));
            let stream = direct_tcp(&origin.endpoint, proxy).await?;
            return Ok((Backend::Direct(stream), index, origin));
        }
        // 提供端只需解析主机并建立 TCP 连接，回源 TLS 和 HTTP 策略留在网关。
        let mut mapping = tcp_mapping(route, (provider, &origin.endpoint));
        mapping.proxy_protocol = route.config.proxy_protocol;
        let (bound, _) =
            request_work_with_proxy(&self.state, &mapping, Kind::Tcp, addresses).await?;
        Ok((Backend::Relay(Box::new(bound)), index, origin))
    }
}

/// 生成后端拨号参数。健康检查没有访问端地址，仅检查目标连通性
pub(super) fn tcp_mapping(route: &PublicRoute, (provider, target): (&str, &str)) -> Mapping {
    Mapping {
        path: route.runtime_path(),
        label: route.config.label.clone(),
        note: String::new(),
        apply_global_security_group: true,
        apply_client_security_group: true,
        kind: Kind::Tcp.name().into(),
        provider: provider.to_owned(),
        port: None,
        udp_policy: None,
        proxy_protocol: None,
        relay_protocol: route.config.relay_protocol,
        relay_compression: route.config.relay_compression,
        applied_revision: None,
        target: target.to_owned(),
        target_protocol: None,
        target_idle_ms: None,
        target_adapter: None,
        enabled: true,
    }
}

pub struct PublicStream {
    pub(super) activity: Option<uuid::Uuid>,
    pub(super) member: usize,
    stream: DuplexStream,
    origin: WebOrigin,
    task: Option<PublicWorkTask>,
    revoked: PublicRevocation,
    hook_headers: HookHeaders,
}

impl PublicStream {
    /// 使用实际建立工作连接的成员，防止故障切换后沿用主目标的证书身份或路径。
    pub(super) fn origin(&self) -> &WebOrigin {
        &self.origin
    }

    /// 由 HTTP 响应持有工作桥，避免 Hyper 提前释放 I/O 时取消半关闭帧。
    pub(super) fn take_work_task(&mut self) -> Option<PublicWorkTask> {
        self.task.take()
    }

    /// 将注解交给当前 HTTP 转发任务。
    pub(super) fn take_hook_headers(&mut self) -> HookHeaders {
        std::mem::take(&mut self.hook_headers)
    }

    /// 同一授权代次同时控制工作流和接入套接字，撤权时释放两端资源。
    pub(super) fn revocation(&self) -> PublicRevocation {
        self.revoked.clone()
    }
}

#[derive(Clone)]
pub(super) struct PublicRevocation {
    route: watch::Receiver<()>,
    link: Option<watch::Receiver<bool>>,
}

impl PublicRevocation {
    /// 将路由撤权或单链路断开通知传递给持有前端套接字的任务
    pub(super) async fn changed(&mut self) {
        tokio::select! {
            _ = self.route.changed() => {}
            _ = async {
                if let Some(link) = &mut self.link {
                    if link.wait_for(|closed| *closed).await.is_err() {
                        pending::<()>().await;
                    }
                } else {
                    pending::<()>().await;
                }
            } => {}
        }
    }
}

pub(super) struct PublicWorkTask {
    task: JoinHandle<()>,
    complete: Option<oneshot::Sender<WorkEnd>>,
    close_peer: bool,
}

enum WorkEnd {
    Drain,
    Abort,
}

impl PublicWorkTask {
    /// 响应结束后允许工作桥发送半关闭帧，并按固定期限释放。
    pub(super) fn finish(mut self) {
        if let Some(complete) = self.complete.take() {
            let _ = complete.send(WorkEnd::Drain);
        }
    }
}

impl Drop for PublicWorkTask {
    fn drop(&mut self) {
        if let Some(complete) = self.complete.take() {
            if self.close_peer {
                let _ = complete.send(WorkEnd::Abort);
            } else {
                self.task.abort();
            }
        }
    }
}

impl Drop for PublicStream {
    fn drop(&mut self) {
        drop(self.task.take());
    }
}

impl AsyncRead for PublicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for PublicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
