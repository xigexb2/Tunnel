//! 有界字节流桥与业务路由共同释放中继资源

use super::{PublicIngress, ResolvedRoute};
use crate::{
    relay::{FlowMetrics, lifetime},
    request_work,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex, split},
    task::JoinHandle,
    time::timeout,
};
use tunnel_protocol::Kind;
use tunnel_storage::{Mapping, PublicRoute};
use tunnel_transport as wire;

const PIPE_CAPACITY: usize = 16 * 1024;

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
        ensure!(
            self.endpoints.health(&persisted).status != "unhealthy",
            "公共路由未通过健康检查"
        );
        let path = route.runtime_path();
        let (mut revoked, traffic) = self.state.watch_route(&route.owner, &path).await;
        drop(guard);
        let account = self.state.traffic(&route.owner).await;
        let mapping = tcp_mapping(&persisted);
        let device = self
            .state
            .history
            .device_traffic(&route.owner, &mapping.provider)
            .await;
        let (bound, _) = tokio::select! {
            biased;
            _ = revoked.changed() => bail!("公共路由访问权限已变更"),
            result = request_work(&self.state, &mapping, Kind::Tcp, false, false) => {
                result.inspect_err(|_| traffic.record_failed_attempt())?
            }
        };
        let (stream, bridge) = duplex(PIPE_CAPACITY);
        let (read, write) = split(bridge);
        let task = tokio::spawn(async move {
            let _slot = slot;
            let _active = traffic.track_session();
            let metrics = FlowMetrics::new(&account, &traffic, &device);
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
        Ok(PublicStream { stream, task })
    }
}

pub(super) fn tcp_mapping(route: &PublicRoute) -> Mapping {
    Mapping {
        path: route.runtime_path(),
        label: route.config.label.clone(),
        kind: Kind::Tcp.name().into(),
        provider: route.config.provider.clone(),
        visitor: None,
        port: None,
        udp_policy: None,
        target: route.config.target.to_string(),
        enabled: true,
    }
}

pub struct PublicStream {
    stream: DuplexStream,
    task: JoinHandle<()>,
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
