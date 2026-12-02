//! 有界字节流桥与业务路由共同释放中继资源

use super::{PublicIngress, ResolvedRoute};
use crate::{
    relay::{FlowMetrics, lifetime},
    request_work_with_proxy,
    server_hooks::HookHeaders,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex, split},
    sync::watch,
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};
use tunnel_protocol::Kind;
use tunnel_session::Bound;
use tunnel_storage::{Mapping, PublicRoute};
use tunnel_transport as wire;

const PIPE_CAPACITY: usize = 16 * 1024;
const GROUP_DIAL_BUDGET: Duration = Duration::from_secs(8);
const GROUP_ATTEMPT_CAP: Duration = Duration::from_secs(2);

impl PublicIngress {
    /// 等到已认证提供端确认目标可用，再把字节流交给公共入口
    pub(super) async fn open_tcp(&self, route: &ResolvedRoute) -> Result<PublicStream> {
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
        let (bound, index, hook_headers) = tokio::select! {
            biased;
            _ = revoked.changed() => bail!("公共路由访问权限已变更"),
            result = async {
                let hook_headers = self.hooks.admit_public(
                    &self.state,
                    &route.owner,
                    &persisted.config,
                    route.peer.source.ip(),
                ).await?;
                let candidates = if persisted.config.backends.is_empty() {
                    self.endpoints.candidates(&persisted, |_| true)
                } else {
                    let controls = self.state.controls.lock().await;
                    self.endpoints
                        .candidates(&persisted, |provider| controls.contains_key(provider))
                };
                ensure!(!candidates.is_empty(), "公共路由没有可用目标");
                let (bound, index) = self.dial_candidates(&persisted, &candidates, addresses).await?;
                Ok::<_, anyhow::Error>((bound, index, hook_headers))
            } => {
                result.inspect_err(|_| traffic.record_failed_attempt())?
            }
        };
        let attribution = self
            .state
            .history
            .relay_traffic(
                &route.owner,
                persisted.config.member(index).0,
                bound.identity_generation,
                &path,
            )
            .await;
        let (stream, bridge) = duplex(PIPE_CAPACITY);
        let (read, write) = split(bridge);
        let ingress_revocation = revoked.clone();
        let task = tokio::spawn(async move {
            let _slot = slot;
            let _active = traffic.track_session();
            let metrics = FlowMetrics::new(&account, &traffic, &attribution);
            let result = tokio::select! {
                biased;
                _ = revoked.changed() => return,
                _ = bound.device_use.cancelled() => return,
                result = timeout(lifetime(bound.expires), wire::stream_bridge_metered(
                    bound.socket, read, write, |len| metrics.record(len, false, true),
                    |len| metrics.record(len, false, false),
                )) => result,
            };
            if let Err(error) = result
                .map_err(anyhow::Error::from)
                .and_then(|result| result)
            {
                tracing::debug!(%error, "公共业务中继已结束");
            }
        });
        Ok(PublicStream {
            stream,
            task,
            revoked: ingress_revocation,
            hook_headers,
        })
    }

    async fn dial_candidates(
        &self,
        route: &PublicRoute,
        candidates: &[usize],
        addresses: Option<(SocketAddr, SocketAddr)>,
    ) -> Result<(Bound, usize)> {
        if route.config.backends.is_empty() {
            let bound = self.dial_member(route, 0, addresses).await?;
            return Ok((bound, 0));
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
            if let Ok(Ok(bound)) =
                timeout_at(deadline, self.dial_member(route, index, addresses)).await
            {
                return Ok((bound, index));
            }
        }
        bail!("公共路由所有可用目标连接均失败")
    }

    async fn dial_member(
        &self,
        route: &PublicRoute,
        index: usize,
        addresses: Option<(SocketAddr, SocketAddr)>,
    ) -> Result<Bound> {
        let mut mapping = tcp_mapping(route, route.config.member(index));
        mapping.proxy_protocol = route.config.proxy_protocol;
        let (bound, _) =
            request_work_with_proxy(&self.state, &mapping, Kind::Tcp, false, false, addresses)
                .await?;
        Ok(bound)
    }
}

/// 生成后端拨号参数。健康检查没有访问端地址，仅检查目标连通性
pub(super) fn tcp_mapping(route: &PublicRoute, (provider, target): (&str, &str)) -> Mapping {
    Mapping {
        path: route.runtime_path(),
        label: route.config.label.clone(),
        kind: Kind::Tcp.name().into(),
        provider: provider.to_owned(),
        visitor: None,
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
    stream: DuplexStream,
    task: JoinHandle<()>,
    revoked: watch::Receiver<()>,
    hook_headers: HookHeaders,
}

impl PublicStream {
    /// 将注解交给当前 HTTP 转发任务。
    pub(super) fn take_hook_headers(&mut self) -> HookHeaders {
        std::mem::take(&mut self.hook_headers)
    }

    /// 同一授权代次同时控制工作流和接入套接字，撤权时释放两端资源。
    pub(super) fn revocation(&self) -> watch::Receiver<()> {
        self.revoked.clone()
    }
}

impl Drop for PublicStream {
    fn drop(&mut self) {
        self.task.abort();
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
