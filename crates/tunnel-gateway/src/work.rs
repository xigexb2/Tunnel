//! 工作票据生命周期及其与控制会话的绑定关系

use super::ServerHooks;
use super::relay::Mode;
use super::server_hooks::{Admission, Event, Subject, WorkTransport};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::oneshot, time::timeout};
use tunnel_pki as pki;
use tunnel_protocol::{
    Kind, Response,
    relay_protocol::{RelayProtocol, RelayWork, RelayWorkMode},
};
use tunnel_session::{Bound, DeviceUse, Pending, State, matches_provider};
use tunnel_storage::{Device, Mapping};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

#[derive(Debug)]
pub(super) struct UdpSessionRequired;

impl std::fmt::Display for UdpSessionRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SUDP 要求提供端和访问端均支持 UDP 会话")
    }
}

impl std::error::Error for UdpSessionRequired {}

pub(super) struct WorkOrigin<'a> {
    pub(super) hooks: &'a ServerHooks,
    pub(super) source: SocketAddr,
    pub(super) transport: WorkTransport,
}

pub(super) async fn bind(
    state: Arc<State>,
    mut socket: Socket,
    device: Device,
    fingerprint: &str,
    ticket: Uuid,
    (expires, device_use): (i64, DeviceUse),
    origin: WorkOrigin<'_>,
) -> Result<()> {
    ensure!(device.role == "provider", "设备不能绑定工作连接");
    let mut pending = {
        let controls = state.controls.lock().await;
        let mut pending = state.pending();
        // 工作连接必须使用接收票据时的控制证书代次。
        let generation = controls
            .get(&device.id)
            .filter(|control| control.certificate == fingerprint)
            .map(|control| control.generation);
        ensure!(
            pending.get(&ticket).is_some_and(|item| {
                matches_provider(item, &device, generation)
                    && item
                        .relay_protocol
                        .is_none_or(|protocol| protocol == relay_protocol(origin.transport))
                    && item
                        .relay_compression
                        .is_none_or(|enabled| enabled == socket.relay_compression())
            }),
            "工作票据无效"
        );
        pending.remove(&ticket).context("工作票据已消费")?
    };
    let event = Event::Work(origin.transport);
    if origin.hooks.enabled(event) {
        let owner = tokio::select! {
            _ = pending.ready.closed() => return Ok(()),
            _ = device_use.cancelled() => return Ok(()),
            owner = state.db.device_owner(&device.id) => owner?.context("设备未关联账号")?,
        };
        let subject = Subject {
            state: &state,
            device: &device,
            owner: &owner,
            device_use: &device_use,
            source: origin.source,
        };
        let admission = tokio::select! {
            _ = pending.ready.closed() => return Ok(()),
            admission = origin.hooks.confirm(event, &mut socket, &subject) => admission?,
        };
        if !matches!(admission, Admission::Allowed) {
            return Ok(());
        }
        let controls = state.controls.lock().await;
        // 插件等待期间上游控制会话可能已重连，旧票据不能绑定到新会话
        ensure!(
            controls.get(&device.id).is_some_and(|control| {
                control.generation == pending.control_generation
                    && control.certificate == fingerprint
            }),
            "工作票据的控制会话已结束"
        );
        ensure!(
            !device_use.is_revoked() && pki::now() < expires,
            "工作连接的设备认证已失效"
        );
    }
    if pending.ready.is_closed() {
        return Ok(());
    }
    wire::send(&mut socket, &Response::Ready).await?;
    pending
        .ready
        .send(Bound {
            socket,
            expires,
            device_use,
        })
        .map_err(|_| anyhow!("访问方已结束"))
}

pub(super) async fn request_work(
    state: &State,
    mapping: &Mapping,
    kind: Kind,
    requested_udp_session: bool,
    require_udp_session: bool,
) -> Result<(Bound, Mode)> {
    request_work_with_proxy(
        state,
        mapping,
        kind,
        requested_udp_session,
        require_udp_session,
        None,
    )
    .await
}

pub(super) async fn request_work_with_proxy(
    state: &State,
    mapping: &Mapping,
    kind: Kind,
    requested_udp_session: bool,
    require_udp_session: bool,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> Result<(Bound, Mode)> {
    let (mut bound, mode) = open_work(
        state,
        mapping,
        kind,
        requested_udp_session,
        require_udp_session,
        addresses,
    )
    .await?;
    let response: Response = wire::receive(&mut bound.socket).await?;
    ensure!(matches!(response, Response::Ready), "目标连接失败");
    Ok((bound, mode))
}

/// 领取与控制会话绑定的工作连接，目标的确认由调用方读取。
pub(super) async fn open_work(
    state: &State,
    mapping: &Mapping,
    kind: Kind,
    requested_udp_session: bool,
    require_udp_session: bool,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> Result<(Bound, Mode)> {
    let ticket = Uuid::new_v4();
    let _cleanup = WorkTicket { state, ticket };
    let (ready, wait) = oneshot::channel();
    let target = mapping.target.parse()?;
    let mode;
    {
        let controls = state.controls.lock().await;
        let provider = controls.get(&mapping.provider).context("设备未上线")?;
        mode = match kind {
            Kind::Tcp => Mode::Tcp,
            Kind::Udp if requested_udp_session && provider.udp_session => Mode::UdpSession,
            Kind::Udp => Mode::UdpSingle,
        };
        if require_udp_session && mode != Mode::UdpSession {
            return Err(UdpSessionRequired.into());
        }
        let protocol = if let Some(protocol) = mapping.relay_protocol {
            ensure!(
                provider
                    .relay_protocols
                    .is_some_and(|supported| supported.contains(protocol)),
                "提供端未声明映射指定的工作中继协议"
            );
            Some(protocol)
        } else {
            provider
                .relay_protocols
                .map(|supported| supported.default_protocol())
        };
        ensure!(
            protocol.is_none_or(|protocol| state.relay_protocols.contains(protocol)),
            "网关未启用所需的工作中继协议"
        );
        ensure!(
            mapping.relay_compression.is_none() || provider.relay_compression.is_some(),
            "提供端未声明逐映射工作中继压缩能力"
        );
        let relay_compression = mapping.relay_compression.or(provider.relay_compression);
        let command = if let Some(version) = mapping.proxy_protocol {
            ensure!(
                kind == Kind::Tcp && provider.proxy_protocol,
                "提供端不支持 PROXY 协议 TCP"
            );
            let (source, destination) = addresses.context("缺少原生 TCP 接入地址")?;
            Response::OpenProxyTcp {
                ticket,
                target,
                version,
                source,
                destination,
            }
        } else if mode == Mode::UdpSession {
            Response::OpenDatagrams { ticket, target }
        } else {
            Response::Open {
                ticket,
                target,
                kind,
            }
        };
        let command = if mapping.relay_protocol.is_some() || mapping.relay_compression.is_some() {
            Response::OpenRelay {
                protocol: protocol.context("提供端未声明默认工作中继协议")?,
                work: RelayWork {
                    ticket,
                    target,
                    compression: mapping.relay_compression,
                    mode: match command {
                        Response::OpenProxyTcp {
                            version,
                            source,
                            destination,
                            ..
                        } => RelayWorkMode::ProxyTcp {
                            version,
                            source,
                            destination,
                        },
                        Response::OpenDatagrams { .. } => RelayWorkMode::Datagrams,
                        _ if kind == Kind::Tcp => RelayWorkMode::Tcp,
                        _ => RelayWorkMode::Udp,
                    },
                },
            }
        } else {
            command
        };
        state.pending().insert(
            ticket,
            Pending {
                device: mapping.provider.clone(),
                control_generation: provider.generation,
                relay_protocol: protocol,
                relay_compression,
                ready,
            },
        );
        if provider.commands.try_send(command).is_err() {
            bail!("控制连接当前不可用");
        }
    }
    let bound = timeout(Duration::from_secs(8), wait).await??;
    Ok((bound, mode))
}

fn relay_protocol(transport: WorkTransport) -> RelayProtocol {
    match transport {
        WorkTransport::TcpTls => RelayProtocol::Tcp,
        WorkTransport::Kcp => RelayProtocol::Kcp,
        WorkTransport::Quic => RelayProtocol::Quic,
        WorkTransport::WsTls => RelayProtocol::Websocket,
        WorkTransport::Wss => RelayProtocol::Wss,
    }
}

struct WorkTicket<'a> {
    state: &'a State,
    ticket: Uuid,
}

impl Drop for WorkTicket<'_> {
    fn drop(&mut self) {
        // 停用映射或访问端取消工作请求时立即清除未消费票据。
        self.state.pending().remove(&self.ticket);
    }
}
