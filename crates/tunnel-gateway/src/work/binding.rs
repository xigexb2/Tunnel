//! 认证并消费提供端单次工作票据，等待准入决策后完成通道绑定。

use crate::{
    ServerHooks,
    server_hooks::{Admission, Event, Subject, WorkHook, WorkTransport},
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{net::SocketAddr, sync::Arc};
use tunnel_pki as pki;
use tunnel_protocol::{Response, relay_protocol::RelayProtocol, snapshot::WorkBinding};
use tunnel_session::{Bound, DeviceUse, State, matches_provider};
use tunnel_storage::Client;
use tunnel_transport::{self as wire, Socket};

pub(crate) struct WorkOrigin<'a> {
    pub(crate) hooks: &'a ServerHooks,
    pub(crate) source: SocketAddr,
    pub(crate) transport: WorkTransport,
}

pub(crate) async fn bind(
    state: Arc<State>,
    mut socket: Socket,
    device: Client,
    fingerprint: &str,
    binding: WorkBinding,
    (expires, device_use): (i64, DeviceUse),
    origin: WorkOrigin<'_>,
) -> Result<()> {
    let ticket = binding.ticket;
    let (mut pending, identity_generation) = {
        let controls = state.controls.lock().await;
        let mut pending = state.pending();
        // 工作连接必须使用接收票据时的控制证书代次。
        let control = controls
            .get(&device.id)
            .filter(|control| control.managed && control.certificate == fingerprint);
        let generation = control.map(|control| control.generation);
        ensure!(
            pending.get(&ticket).is_some_and(|item| {
                matches_provider(item, &device, generation)
                    && item.revision == binding.revision
                    && item
                        .relay_protocol
                        .is_none_or(|protocol| protocol == origin.transport.protocol())
                    && item
                        .relay_compression
                        .is_none_or(|enabled| enabled == socket.relay_compression())
            }),
            "工作票据无效"
        );
        (
            pending.remove(&ticket).context("工作票据已消费")?,
            control.context("提供端控制会话已结束")?.identity_generation,
        )
    };
    let event = Event::Work(WorkHook {
        transport: origin.transport,
        path: &pending.path,
        ticket,
        control_generation: pending.control_generation,
    });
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
    }
    ensure!(
        !device_use.is_revoked() && pki::now() < expires,
        "工作连接的设备认证已失效"
    );
    if pending.ready.is_closed() {
        return Ok(());
    }
    let confirmed = match binding.revision {
        Some(revision) => Response::ChannelBound { ticket, revision },
        None => Response::Ready,
    };
    tokio::select! {
        biased;
        _ = pending.ready.closed() => return Ok(()),
        _ = device_use.cancelled() => return Ok(()),
        result = wire::send(&mut socket, &confirmed) => result?,
    }
    pending
        .ready
        .send(Bound {
            socket: state
                .work_metrics
                .relay
                .bind(origin.transport.protocol(), socket),
            protocol: origin.transport.protocol(),
            expires,
            device_use,
            identity_generation,
        })
        .map_err(|_| anyhow!("访问方已结束"))
}

impl WorkTransport {
    pub(crate) fn protocol(self) -> RelayProtocol {
        match self {
            Self::TcpTls => RelayProtocol::Tcp,
            Self::Mqtt => RelayProtocol::Mqtt,
            Self::Kcp => RelayProtocol::Kcp,
            Self::Quic => RelayProtocol::Quic,
            Self::WsTls => RelayProtocol::Websocket,
            Self::Wss => RelayProtocol::Wss,
        }
    }
}
