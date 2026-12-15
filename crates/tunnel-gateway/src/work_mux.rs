//! 已认证的复用承载仍对每条工作流执行限额、撤权和票据校验。

use super::{ServerHooks, WorkOrigin, WorkTransport, bind, work::RelayStream};
use anyhow::{Context, Result, ensure};
use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::sleep,
};
use tokio_tungstenite::tungstenite::{
    handshake::server::{ErrorResponse, Response as HttpResponse},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
};
use tunnel_pki as pki;
use tunnel_protocol::{binary::envelope::Protocol, snapshot::WorkBinding};
use tunnel_session::{DeviceUse, State};
use tunnel_storage::Client;
use tunnel_transport::{self as wire, MultiplexServer, RelayFeatures, Socket, TransportTokenGate};

static SESSIONS: Semaphore = Semaphore::const_new(128);
static WORK_STREAMS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(1024)));
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct AuthorizedWork {
    pub(super) device: Client,
    pub(super) fingerprint: String,
    pub(super) device_use: DeviceUse,
    pub(super) expires: i64,
}

pub(super) struct WorkSession {
    pub(super) identity: AuthorizedWork,
    pub(super) authorization: HeaderMap,
    pub(super) compression: bool,
    pub(super) hooks: ServerHooks,
    pub(super) source: SocketAddr,
    pub(super) transport: WorkTransport,
}

#[derive(Default)]
pub(super) struct Upgrade {
    pub(super) features: RelayFeatures,
    pub(super) authorization: HeaderMap,
}

#[expect(clippy::result_large_err)]
pub(super) fn respond(
    headers: &HeaderMap,
    response: &mut HttpResponse,
    multiplex: bool,
) -> std::result::Result<Upgrade, ErrorResponse> {
    let reject = || {
        let mut error = ErrorResponse::new(Some("工作中继功能不可用".into()));
        *error.status_mut() = StatusCode::BAD_REQUEST;
        error
    };
    let features = wire::read_relay_features(headers).map_err(|_| reject())?;
    if features.multiplex && !multiplex {
        return Err(reject());
    }
    let mut authorization = HeaderMap::new();
    if features.multiplex
        && let Some(value) = headers.get(AUTHORIZATION)
    {
        let mut value = value.clone();
        value.set_sensitive(true);
        authorization.insert(AUTHORIZATION, value);
    }
    wire::write_relay_features(response.headers_mut(), features);
    Ok(Upgrade {
        features,
        authorization,
    })
}

pub(super) async fn serve(
    state: Arc<State>,
    socket: Socket,
    token: &TransportTokenGate,
    session: WorkSession,
) -> Result<()> {
    ensure!(session.valid(token), "复用工作中继认证已失效");
    let _session_permit = SESSIONS.try_acquire().context("复用工作中继连接已满")?;
    let mut multiplexer = MultiplexServer::new(socket)?;
    let _carrier = state
        .work_metrics
        .relay
        .yamux_carrier(session.transport.protocol());
    let session = Arc::new(session);
    let mut tasks = JoinSet::new();
    let remaining = session.identity.expires.saturating_sub(pki::now()).max(0) as u64;
    let deadline = sleep(Duration::from_secs(remaining));
    // 绑定任务会把套接字交给访问侧。最后一个子流释放后才开始计算承载空闲时间。
    let streams = watch::Sender::new(());
    let wait_idle = || async {
        streams.closed().await;
        sleep(IDLE_TIMEOUT).await;
    };
    let idle = wait_idle();
    tokio::pin!(deadline, idle);
    loop {
        tokio::select! {
            _ = &mut deadline => return Ok(()),
            _ = session.identity.device_use.cancelled() => return Ok(()),
            _ = &mut idle => return Ok(()),
            stream = multiplexer.accept() => {
                let Some(stream) = stream? else { return Ok(()) };
                if !session.valid(token) {
                    // 停止新工作流，继续驱动已经授权的子流到关闭或有效期结束。
                    drop(stream);
                    continue;
                }
                let Ok(permit) = WORK_STREAMS.clone().try_acquire_owned() else { continue };
                let stream = RelayStream::new(stream, permit).with_carrier(streams.subscribe());
                idle.set(wait_idle());
                let socket = Socket::native(Box::new(stream))
                    .with_protocol(Protocol::Relay)
                    .with_relay_compression(session.compression);
                let (state, session, token) = (state.clone(), session.clone(), token.clone());
                tasks.spawn(async move {
                    if let Err(error) = session.bind(state, socket, &token).await {
                        tracing::debug!(%error, "复用工作流已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => {
                if let Err(error) = result {
                    tracing::error!(%error, "复用工作流任务异常退出");
                }
            },
        }
    }
}

impl WorkSession {
    fn valid(&self, token: &TransportTokenGate) -> bool {
        pki::now() < self.identity.expires
            && !self.identity.device_use.is_revoked()
            && token.authorizes(&self.authorization)
    }

    async fn bind(
        &self,
        state: Arc<State>,
        mut socket: Socket,
        token: &TransportTokenGate,
    ) -> Result<()> {
        let binding = {
            let _waiting = state.work_metrics.relay.waiting(self.transport.protocol());
            WorkBinding::from_request(wire::receive(&mut socket).await?)
                .context("复用工作流只接受工作票据绑定")?
        };
        ensure!(self.valid(token), "复用工作流认证已失效");
        bind(
            state,
            socket,
            self.identity.device.clone(),
            &self.identity.fingerprint,
            binding,
            (self.identity.expires, self.identity.device_use.clone()),
            WorkOrigin {
                hooks: &self.hooks,
                source: self.source,
                transport: self.transport,
            },
        )
        .await
    }
}
