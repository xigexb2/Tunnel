//! Endpoint 本地监听句柄。

use anyhow::{Context, Result};
use std::sync::Arc;
use tokio::{
    sync::{oneshot, watch},
    task::{JoinHandle, JoinSet},
};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::endpoint_ingress::{Kind, Route};
use tunnel_transport::{accept_tcp, bind_tcp_listener, bind_udp_listener};

use super::{ingress_quic, ingress_stream, ingress_udp};
use crate::security;

/// 每个字节流入口同时处理的最大连接数。
const MAX_CONNECTIONS: usize = 4096;

/// 监听任务由配置管理器独占。句柄在正常撤销及任务取消时均负责回收。
pub(super) struct ListenerHandle {
    pub(super) id: uuid::Uuid,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    grant: Option<watch::Sender<uuid::Uuid>>,
}

impl ListenerHandle {
    /// 接管各协议监听器创建的后台任务。
    pub(super) fn from_parts(
        id: uuid::Uuid,
        stop: oneshot::Sender<()>,
        task: JoinHandle<()>,
    ) -> Self {
        Self {
            id,
            stop: Some(stop),
            task,
            grant: None,
        }
    }

    /// 任务自行退出之后，旧句柄不能再用作已监听的依据。
    pub(super) fn is_running(&self) -> bool {
        self.stop.is_some() && !self.task.is_finished()
    }

    /// 承载协议可以按新请求读取授权时，登记其授权更新通道。
    pub(super) fn with_grant(mut self, grant: watch::Sender<uuid::Uuid>) -> Self {
        self.grant = Some(grant);
        self
    }

    /// 对路由及安全材料均未变化的入口热更新访问授权。
    pub(super) fn replace_grant(&self, grant: uuid::Uuid) -> bool {
        self.grant.as_ref().is_some_and(|tx| tx.send(grant).is_ok())
    }

    /// 绑定本地套接字，初始化策略并启动对应协议的监听任务。
    pub(super) async fn bind(
        mut route: Route,
        grant: uuid::Uuid,
        gateway_endpoint: String,
        identity: watch::Receiver<Arc<ActiveIdentity>>,
    ) -> Result<Self> {
        // HTTP/3 和 QUIC 使用独立的 QUIC 监听器，不能把握手包当成裸 UDP。
        // TLS-UDP 需要 DTLS 记录层，仓库没有可复用的 DTLS 实现，必须明确拒绝。
        if matches!(route.kind, Kind::Http3 | Kind::Quic) {
            return ingress_quic::bind(route, grant, gateway_endpoint, identity).await;
        }
        if route.kind == Kind::TlsUdp {
            anyhow::bail!("Endpoint TLS-UDP 需要 DTLS 记录层，当前配置不支持");
        }
        if ingress_udp::is_datagram(route.kind) {
            let listener = bind_udp_listener(route.listen)
                .with_context(|| format!("绑定 Endpoint 入口 {}", route.listen))?;
            let endpoint_security =
                security::EndpointSecurity::new(route.kind, route.security.as_ref())?;
            // 策略已经编译，后续会话无需重复复制原始安全材料。
            route.security = None;
            let (stop, stopped) = oneshot::channel();
            let (updates, current) = watch::channel(grant);
            let id = route.id;
            let task = tokio::spawn(async move {
                if let Err(error) = ingress_udp::serve(
                    listener,
                    route,
                    current,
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
            return Ok(Self::from_parts(id, stop, task).with_grant(updates));
        }
        let listener = bind_tcp_listener(route.listen)
            .with_context(|| format!("绑定 Endpoint 入口 {}", route.listen))?;
        let kind = route.kind;
        let materials = route.security.take();
        // 编译策略和加载私钥不得阻塞租约定时器，业务连接也无需再复制这些原文。
        let (endpoint_security, tls) = tokio::task::spawn_blocking(move || {
            let security = security::EndpointSecurity::new(kind, materials.as_ref())?;
            let tls = match kind {
                Kind::Tls | Kind::Https | Kind::Wss => {
                    Some(ingress_stream::build_tls(materials.as_ref())?)
                }
                Kind::Tcp | Kind::Http | Kind::Ws => None,
                _ => anyhow::bail!("Endpoint 数据报入口必须使用 UDP 监听"),
            };
            Ok::<_, anyhow::Error>((security, tls))
        })
        .await
        .context("Endpoint 策略初始化任务异常")??;
        let (stop, mut stopped) = oneshot::channel();
        let (updates, current) = watch::channel(grant);
        let id = route.id;
        let task = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    Some(_) = jobs.join_next() => {}
                    accepted = accept_tcp(&listener) => {
                        let (stream, peer) = match accepted {
                            Ok(value) => value,
                            Err(error) => {
                                tracing::warn!(listen = %route.listen, %error, "Endpoint 监听接收连接失败");
                                break;
                            }
                        };
                        if !endpoint_security.allows(peer, route.listen.port()) || jobs.len() >= MAX_CONNECTIONS { continue; }
                        // HTTP 长连接中的每个新请求均须使用最新入口授权。
                        let grant = current.clone();
                        let route = route.clone();
                        let tls = tls.clone();
                        let endpoint = gateway_endpoint.clone();
                        let id = identity.clone();
                        let endpoint_security = endpoint_security.clone();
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
                }
            }
            drop(listener);
            jobs.shutdown().await;
        });
        Ok(Self::from_parts(id, stop, task).with_grant(updates))
    }

    /// 批量撤销时先向所有过时监听发出停止信号，再逐一等待端口释放。
    pub(super) fn request_stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    /// 保持任务句柄归属，等待过程中被取消时仍由析构路径终止任务。
    pub(super) async fn stop(mut self) {
        self.request_stop();
        let _ = (&mut self.task).await;
    }
}

impl Drop for ListenerHandle {
    /// 在控制任务取消或超时时阻止残留监听脱离管理器继续运行。
    fn drop(&mut self) {
        self.request_stop();
        self.task.abort();
    }
}
