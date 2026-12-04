//! TCP 访问在读取业务字节前完成直连或授权中继路径选择。

use super::{VisitRoute, open, ready};
use crate::p2p::{self, Backoff};
use anyhow::{Context, Result};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout_at},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{managed_visitors::Kind, p2p::BackoffReason};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

const NEGOTIATION_GRACE: Duration = Duration::from_millis(200);

pub(super) async fn forward(
    tcp: TcpStream,
    config: &Config,
    id: &ActiveIdentity,
    route: &VisitRoute,
    backoff: &Backoff,
    reusable: &p2p::reusable::Pool,
) -> Result<()> {
    wire::tune_tcp(&tcp);
    let endpoint = route.endpoint.as_str();
    let mut attempt = None;
    let mut skipped = None;
    if route.kind == Kind::Xtcp && !endpoint.starts_with("http") && !id.tls.uses_upstream_proxy() {
        let policy = route.xtcp_retry.unwrap_or_default();
        let budget = u64::from(policy.direct_timeout_ms);
        let now = Instant::now();
        let deadline = now + Duration::from_millis(budget);
        let identity = tunnel_pki::fingerprint(id.identity.chain.as_bytes());
        reusable.recovery.notify_one();
        // 已有协商时短等结果。协商完成后，等待的请求可并行使用已建直连。
        let negotiation = if reusable.path_count(&identity) == 0 {
            match reusable.negotiation.try_write() {
                Ok(guard) => Some(guard),
                Err(_) => {
                    let grace = deadline.min(now + NEGOTIATION_GRACE);
                    drop(timeout_at(grace, reusable.negotiation.read()).await);
                    None
                }
            }
        } else {
            None
        };
        if let Some(application) = reusable.open(&identity, deadline).await {
            drop(negotiation);
            return application.bridge(tcp).await;
        }
        // 已建路径的单次打开超时由后台后续探测，避免前台重复打洞和反复换路。
        if let Some(negotiation) = negotiation
            && Instant::now() < deadline
            && reusable.path_count(&identity) == 0
        {
            match backoff.start(route.xtcp_retry) {
                Ok(mut probe) => {
                    let attempt_id = Uuid::new_v4().to_string();
                    match p2p::visit(
                        endpoint,
                        (id, &id.trust),
                        &route.path,
                        route.grant,
                        Some(&attempt_id),
                        deadline.saturating_duration_since(Instant::now()),
                    )
                    .await
                    {
                        Ok(direct) if direct.connection.is_some() => {
                            let application = timeout_at(
                                deadline,
                                reusable.insert(direct, identity, config.clone(), deadline),
                            )
                            .await
                            .context("XTCP 等待复用业务流超时")
                            .and_then(|result| result);
                            match application {
                                Ok(application) if probe.ready() => {
                                    drop(negotiation);
                                    return application.bridge(tcp).await;
                                }
                                Ok(_) => {
                                    attempt = Some(attempt_id);
                                    tracing::debug!("XTCP 协商代次已变化，尝试授权中继");
                                }
                                Err(error) => {
                                    probe.failed();
                                    attempt = Some(attempt_id);
                                    tracing::debug!(%error, "XTCP 复用业务流未建立，尝试授权中继");
                                }
                            }
                        }
                        Ok(direct) if probe.ready() => {
                            drop(negotiation);
                            let result = direct.bridge(tcp, Some(config)).await;
                            if result.is_err() {
                                probe.failed();
                            }
                            return result;
                        }
                        Ok(_) => {
                            attempt = Some(attempt_id);
                            tracing::debug!("XTCP 协商代次已变化，尝试授权中继");
                        }
                        Err(error) => {
                            probe.failed();
                            attempt = Some(attempt_id);
                            tracing::debug!(%error, "XTCP 协商结束，尝试授权中继");
                        }
                    }
                }
                Err(reason) => skipped = Some(reason),
            }
        }
    }
    let socket = relay(
        endpoint,
        id,
        route,
        tcp.peer_addr()?,
        attempt.as_deref(),
        skipped,
    )
    .await?;
    wire::tcp_bridge(socket, tcp).await
}

async fn relay(
    endpoint: &str,
    id: &ActiveIdentity,
    route: &VisitRoute,
    peer: SocketAddr,
    attempt: Option<&str>,
    skipped: Option<BackoffReason>,
) -> Result<Socket> {
    let request = route.request(peer);
    let socket = if let Some(reason) = skipped {
        let socket = wire::connect_p2p_backoff(endpoint, &route.path, &id.tls, reason).await?;
        ready(socket, &request).await
    } else {
        open(endpoint, id, &route.path, attempt, request).await
    };
    socket.context("打开 TCP 业务隧道")
}
