//! 将 MQTT 会话内的控制和工作流绑定到已经认证的设备。

use super::{Negotiated, dispatch};
use crate::{ServerHooks, WorkOrigin, WorkTransport, bind, control::control, device_stream};
use anyhow::{Context, Result, bail, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{io::AsyncReadExt, task::JoinSet, time::timeout};
use tunnel_protocol::{Request, binary::envelope::Protocol, snapshot::WorkBinding};
use tunnel_session::{DeviceUse, State};
use tunnel_storage::{self as store, Client};
use tunnel_transport::{self as wire, BridgeServer, BridgeStreamKind, Io, Socket};

const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SUBSTREAMS: usize = 258;
const MQTT_SOURCE: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

#[derive(Clone)]
struct Peer {
    device: Client,
    fingerprint: Arc<str>,
    device_use: DeviceUse,
    expires: i64,
}

pub(crate) async fn serve(
    state: Arc<State>,
    stream: Box<dyn Io>,
    fingerprint: String,
    device_id: &str,
    server_expires: i64,
    hooks: ServerHooks,
    mut cancel: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    let (device, expires) = store::authorize_control(&state.db, &fingerprint)
        .await
        .context("核对 MQTT 对端证书登记")?;
    ensure!(device.id == device_id, "MQTT 主题与设备证书身份不匹配");
    let device_use = device_stream::certificate_use(&state, &fingerprint, true)
        .await
        .context("确认 MQTT 客户端接入权限")?;
    let peer = Peer {
        device,
        fingerprint: Arc::from(fingerprint),
        device_use,
        expires: expires.min(server_expires),
    };
    let mut server = BridgeServer::new(Box::new(device_stream::DeviceStream::new(
        stream,
        peer.device_use.clone(),
    )));
    let mut primary = JoinSet::new();
    let mut jobs = JoinSet::new();
    let state_ref = &state;
    let hooks_ref = &hooks;
    let peer_ref = &peer;
    let result = async {
        let first = timeout(OPEN_TIMEOUT, server.accept()).await.context("等待 MQTT 首条控制流超时")??.context("MQTT 控制流尚未打开")?;
        let (state, hooks, peer) = (state_ref.clone(), hooks_ref.clone(), peer_ref.clone());
        primary.spawn(async move { serve_control(state, first, peer, hooks).await });
        loop {
            tokio::select! {
                _ = &mut cancel => break,
                _ = peer_ref.device_use.cancelled() => break,
                Some(result) = primary.join_next() => {
                    result??;
                    break;
                }
                result = server.accept() => {
                    let Some(stream) = result? else { break; };
                    if jobs.len() >= MAX_SUBSTREAMS - 1 {
                        continue;
                    }
                    let (state, hooks, peer) = (state_ref.clone(), hooks_ref.clone(), peer_ref.clone());
                    jobs.spawn(async move {
                        if let Err(error) = serve_substream(state, stream, peer, hooks).await {
                            tracing::debug!(%error, "MQTT 业务子流已结束");
                        }
                    });
                }
                Some(result) = jobs.join_next() => {
                    if let Err(error) = result {
                        tracing::debug!(%error, "MQTT 业务子流任务已结束");
                    }
                }
            }
        }
        Ok(())
    }
    .await;
    // 先关闭承载唤醒控制处理器，再等它完成在线状态和审计回收。
    drop(server);
    jobs.shutdown().await;
    let _ = timeout(OPEN_TIMEOUT, primary.join_next()).await;
    result
}

async fn control_request(stream: Box<dyn Io>, managed: bool) -> Result<(Negotiated, Request)> {
    timeout(OPEN_TIMEOUT, async {
        let mut negotiated = super::native_control::negotiate(stream, None, true, managed)
            .await
            .context("协商 MQTT 原生控制能力")?;
        let request = wire::receive(&mut negotiated.socket)
            .await
            .context("读取 MQTT 控制流请求")?;
        Ok((negotiated, request))
    })
    .await
    .context("MQTT 控制流协商超时")?
}

async fn serve_control(
    state: Arc<State>,
    mut stream: Box<dyn Io>,
    peer: Peer,
    hooks: ServerHooks,
) -> Result<()> {
    ensure!(
        matches!(
            BridgeStreamKind::receive(&mut *stream).await?,
            BridgeStreamKind::Control
        ),
        "MQTT 会话首条子流必须用于控制"
    );
    let (negotiated, request) = control_request(stream, true).await?;
    ensure!(
        matches!(request, Request::ControlManaged),
        "MQTT 控制流只接受托管登录"
    );
    let Negotiated {
        socket,
        access_token,
        mut capabilities,
        ..
    } = negotiated;
    ensure!(
        capabilities.relay_protocols
            == Some(tunnel_protocol::relay_protocol::RelayProtocols::new(
                tunnel_protocol::relay_protocol::RelayProtocol::Mqtt
            ))
            && !capabilities.p2p
            && !capabilities.p2p_candidates,
        "MQTT 控制流声明了不适用的中继能力"
    );
    let access_token = access_token.as_ref().and_then(|token| token.to_str().ok());
    let oidc_expiry = hooks.oidc_expires(access_token, &peer.device.id)?;
    capabilities.mqtt = true;
    capabilities.work_revision = true;
    capabilities.mapping_assignment = capabilities.config_snapshot;
    capabilities.device_logs = true;
    control(
        state,
        socket,
        peer.device,
        peer.fingerprint.to_string(),
        peer.expires.min(oidc_expiry.unwrap_or(i64::MAX)),
        (capabilities, peer.device_use),
        (MQTT_SOURCE, &hooks),
    )
    .await
}

async fn serve_substream(
    state: Arc<State>,
    mut stream: Box<dyn Io>,
    peer: Peer,
    hooks: ServerHooks,
) -> Result<()> {
    match BridgeStreamKind::receive(&mut *stream).await? {
        BridgeStreamKind::Control => bail!("MQTT 会话只允许一条主控制流"),
        BridgeStreamKind::Work => {
            let compression = match timeout(OPEN_TIMEOUT, stream.read_u8()).await?? {
                0 => false,
                1 => true,
                _ => bail!("MQTT 工作流压缩设置无效"),
            };
            let mut socket = Socket::native(stream)
                .with_protocol(Protocol::Relay)
                .with_relay_compression(compression);
            let binding = {
                let _waiting = state
                    .work_metrics
                    .relay
                    .waiting(WorkTransport::Mqtt.protocol());
                let request =
                    timeout(state.relay_handshake_timeout, wire::receive(&mut socket)).await??;
                WorkBinding::from_request(request).context("MQTT 工作流只接受工作连接绑定")?
            };
            bind(
                state,
                socket,
                peer.device,
                &peer.fingerprint,
                binding,
                (peer.expires, peer.device_use),
                WorkOrigin {
                    hooks: &hooks,
                    source: MQTT_SOURCE,
                    transport: WorkTransport::Mqtt,
                },
            )
            .await
        }
        BridgeStreamKind::Renew => {
            let (negotiated, request) = control_request(stream, false).await?;
            let access_token = negotiated
                .access_token
                .as_ref()
                .and_then(|token| token.to_str().ok());
            hooks.oidc_expires(access_token, &peer.device.id)?;
            let (operation, csr) = match request {
                Request::Renew { csr } => (None, csr),
                Request::RenewIdentity { operation_id, csr } => (Some(operation_id), csr),
                _ => bail!("MQTT 换证流只接受证书签发请求"),
            };
            let result = state
                .db
                .issue_device_rotation(
                    &state.issuer,
                    &peer.device.id,
                    &peer.fingerprint,
                    operation,
                    csr,
                )
                .await;
            dispatch::finish_issue(negotiated.socket, result).await
        }
    }
}
