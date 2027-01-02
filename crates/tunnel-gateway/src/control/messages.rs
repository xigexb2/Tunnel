//! 当前控制连接上的配置同步与设备回执校验。

use super::{device_extensions, liveness, mapping_assignments};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, time::Duration};
use tunnel_pki as pki;
use tunnel_protocol::{Request, Response};
use tunnel_session::{DeviceUse, SnapshotExchange, State};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

pub(super) async fn handle_snapshot(
    (socket, liveness): (&mut Socket, &liveness::Liveness),
    exchange: SnapshotExchange,
    expires: i64,
    device_use: &DeviceUse,
    state: &State,
    provider: (&str, &str, Uuid),
    mut runtime: Option<&mut device_extensions::RuntimeControl<'_>>,
) -> Result<()> {
    if exchange.reply.is_closed() {
        return Ok(());
    }
    let command = exchange.command;
    let version = command.version();
    let expected = command.expected_stage();
    let received = tokio::time::timeout(Duration::from_secs(4), async {
        wire::send(
            socket,
            &Response::ConfigSnapshot {
                message: command.clone(),
            },
        )
        .await?;
        mapping_assignments::record_dispatch(state, provider, &command).await?;
        loop {
            let request = liveness.read(socket).await?.context("主控制连接已关闭")?;
            if matches!(
                request,
                Request::VisitorConfigApplied { .. } | Request::VisitorListenerReserved { .. }
            ) {
                continue;
            }
            if let Some(runtime) = runtime.as_deref_mut()
                && runtime.handle_request(state, socket, &request).await?
            {
                continue;
            }
            let Request::ConfigSnapshot { message } = request else {
                anyhow::bail!("主控制连接收到不支持的请求");
            };
            if message.version == version
                && (message.stage == expected
                    || message.stage == tunnel_protocol::snapshot::Stage::Rejected)
            {
                return Ok(message);
            }
        }
    })
    .await
    .context("主控制连接等待配置确认超时")??;
    ensure!(
        pki::now() < expires && !device_use.is_revoked(),
        "控制证书已失效"
    );
    let _ = exchange.reply.send(received);
    Ok(())
}

pub(super) async fn handle_peer(
    state: &State,
    socket: &mut Socket,
    request: Request,
    snapshots: bool,
    visitor: bool,
    endpoint: bool,
    runtime: Option<&mut device_extensions::RuntimeControl<'_>>,
    identity: (&str, &str, SocketAddr),
    generation: Uuid,
) -> Result<()> {
    match request {
        Request::ConfigSnapshot { .. } if snapshots => {}
        Request::VisitorConfigApplied { .. } | Request::VisitorListenerReserved { .. }
            if visitor => {}
        Request::EndpointIngressApplied { applied } if endpoint => {
            applied.validate()?;
            let Some(changed) = state
                .endpoint_ingress
                .record_applied(identity.1, generation, &applied)
                .await
            else {
                tracing::warn!(
                    endpoint = identity.1,
                    grant = %applied.grant,
                    revision = %applied.revision,
                    "丢弃过期或非当前 Endpoint 入口回执"
                );
                return Ok(());
            };
            if !changed {
                return Ok(());
            }
            let status = match applied.status {
                tunnel_protocol::endpoint_ingress::AppliedStatus::Applied => "applied",
                tunnel_protocol::endpoint_ingress::AppliedStatus::Rejected => "rejected",
                tunnel_protocol::endpoint_ingress::AppliedStatus::Unsupported => "unsupported",
                tunnel_protocol::endpoint_ingress::AppliedStatus::Occupied => "occupied",
            };
            let reason = applied.reason.as_deref().unwrap_or("none");
            let reason = format!("status={status} reason={reason}");
            state.history.operation_with_source(
                identity.0,
                identity.1,
                "endpoint_ingress.apply",
                &reason,
                Some(identity.2.ip()),
            );
            tracing::info!(
                endpoint = identity.1, source = %identity.2, operation = "endpoint_ingress.apply",
                revision = %applied.revision, status, reason,
                "Endpoint 公网入口配置回执"
            );
        }
        Request::EndpointPortStatus { mut report } if endpoint => {
            if !state
                .endpoint_ingress
                .accepts_port_status(identity.1, generation, &mut report)
                .await
            {
                tracing::warn!(
                    endpoint = identity.1,
                    revision = %report.revision,
                    "丢弃过期或非当前 Endpoint 端口状态"
                );
                return Ok(());
            }
            // 只接受当前 Endpoint 端口资源中的协议状态，防止合法设备密钥伪造其他端口。
            let endpoint_id = identity.1;
            let resources = state.db.port_pool_entries().await?;
            let authorized = |entry: &tunnel_protocol::endpoint_port_status::Entry| {
                resources.iter().any(|resource| {
                    resource.endpoint_ids.iter().any(|id| id == endpoint_id)
                        && resource.port == entry.port
                        && match entry.protocol {
                            tunnel_protocol::endpoint_port_status::Protocol::Tcp => {
                                resource.tcp_allocated
                            }
                            tunnel_protocol::endpoint_port_status::Protocol::Udp => {
                                resource.udp_allocated
                            }
                        }
                })
            };
            if report.entries.iter().any(|entry| !authorized(entry)) {
                tracing::warn!(
                    endpoint = endpoint_id,
                    "丢弃包含未授权端口的 Endpoint 状态快照"
                );
                return Ok(());
            }
            state
                .endpoint_port_status
                .record(identity.1, generation, &report)
                .await?;
        }
        request @ (Request::DeviceRuntimeApplied { .. }
        | Request::DeviceLogs { .. }
        | Request::DeviceResources { .. }
        | Request::DdnsObservation { .. }
        | Request::DdnsClientUpdateResult { .. }) => {
            let runtime = runtime.context("主控制连接未启用设备运行消息")?;
            ensure!(
                runtime.handle_request(state, socket, &request).await?,
                "主控制连接收到未协商的设备日志"
            );
        }
        _ => anyhow::bail!("主控制连接收到不支持的请求"),
    }
    Ok(())
}
