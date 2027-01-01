//! WebSocket 升级后的字节流和多目标业务转发。

use super::super::work::PublicWorkTask;
use super::{HEAD_TIMEOUT, ProxyResponse, error_response, upstream::Upstream};
use crate::public_ingress::{
    PublicIngress, ResolvedRoute, socket_route::SocketSession, work::PublicRevocation,
};
use anyhow::{Context, Result, ensure};
use futures_util::{SinkExt, StreamExt};
use hyper::{
    StatusCode,
    header::{CONNECTION, UPGRADE},
    upgrade::OnUpgrade,
};
use hyper_util::rt::TokioIo;
use pingora_core::protocols::http::v1::client::HttpSession;
use std::{sync::Mutex, time::Duration};
use tokio::{
    io::{AsyncWriteExt, copy},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::Role},
};
use tunnel_protocol::frame::MAX_UDP;
use tunnel_session::{ActiveLink, ActiveLinkKind, ActiveLinkMetadata};
use tunnel_storage::PublicKind;
use tunnel_transport::bandwidth::BandwidthLimiter;

const QUEUE_DEPTH: usize = 4;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

#[expect(
    clippy::large_enum_variant,
    reason = "升级后直接移交会话，避免为每条连接额外分配堆对象"
)]
pub(super) enum Switched {
    Proxied {
        frontend: OnUpgrade,
        backend: Box<HttpSession>,
        writer: Upstream,
        _task: Option<PublicWorkTask>,
        revoked: PublicRevocation,
    },
    Socket {
        frontend: OnUpgrade,
        session: SocketSession,
    },
}

pub(super) async fn accept(
    routing: &PublicIngress,
    route: &ResolvedRoute,
    frontend: OnUpgrade,
    expected: &str,
    switched: &Mutex<Option<Switched>>,
) -> ProxyResponse {
    let session = match routing.open_socket(route).await {
        Ok(session) => session,
        Err(error) => {
            tracing::debug!(%error, "WebSocket 业务目标未就绪");
            return error_response(StatusCode::BAD_GATEWAY);
        }
    };
    let mut slot = match switched.lock() {
        Ok(slot) => slot,
        Err(_) => return error_response(StatusCode::SERVICE_UNAVAILABLE),
    };
    let mut response = error_response(StatusCode::SWITCHING_PROTOCOLS);
    let headers = response.headers_mut();
    headers.insert(
        CONNECTION,
        hyper::header::HeaderValue::from_static("Upgrade"),
    );
    headers.insert(
        UPGRADE,
        hyper::header::HeaderValue::from_static("websocket"),
    );
    let Ok(expected) = hyper::header::HeaderValue::from_str(expected) else {
        return error_response(StatusCode::BAD_REQUEST);
    };
    headers.insert("sec-websocket-accept", expected);
    *slot = Some(Switched::Socket { frontend, session });
    response
}

impl Switched {
    pub(super) async fn bridge(self) -> Result<()> {
        match self {
            Self::Socket { frontend, session } => {
                let frontend = timeout(HEAD_TIMEOUT, frontend).await??;
                let limits = tunnel_transport::limits()
                    .max_message_size(Some(MAX_UDP))
                    .max_frame_size(Some(MAX_UDP));
                let socket = WebSocketStream::from_raw_socket(
                    TokioIo::new(frontend),
                    Role::Server,
                    Some(limits),
                )
                .await;
                fanout(socket, session).await
            }
            Self::Proxied {
                frontend,
                mut backend,
                mut writer,
                _task,
                mut revoked,
            } => {
                tokio::select! {
                    biased;
                    _ = revoked.changed() => Ok(()),
                    result = async {
                        let client=timeout(HEAD_TIMEOUT,frontend).await??;
                        let (mut incoming,mut outgoing)=tokio::io::split(TokioIo::new(client));
                        // 升级响应可能和首帧同包到达，必须先消费 Pingora 保存的预读数据。
                        let down=async {
                            while let Some(bytes)=backend.read_body_bytes().await? {
                                outgoing.write_all(&bytes).await?;
                                outgoing.flush().await?;
                            }
                            outgoing.shutdown().await?;
                            Ok::<_,anyhow::Error>(())
                        };
                        let up=async {
                            copy(&mut incoming,&mut writer).await?;
                            writer.shutdown().await?;
                            Ok::<_,anyhow::Error>(())
                        };
                        tokio::pin!(up,down);
                        tokio::select!{
                            result=&mut up=>{result?;timeout(CLOSE_TIMEOUT,down).await?},
                            result=&mut down=>{result?;timeout(CLOSE_TIMEOUT,up).await?},
                        }
                    } => result,
                }
            }
        }
    }
}

async fn fanout<I>(socket: WebSocketStream<I>, session: SocketSession) -> Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let SocketSession {
        targets,
        mut revoked,
        mut permissions,
        route,
        state,
        peer,
    } = session;
    let transport = targets
        .first()
        .and_then(|target| target.transport())
        .filter(|protocol| {
            targets
                .iter()
                .all(|target| target.transport() == Some(*protocol))
        });
    let provider = (targets.len() == 1).then(|| targets[0].provider.clone());
    let security_rule = state
        .db
        .route_access(&route.owner, &route.runtime_path())
        .await?
        .and_then(|access| {
            let (_, rule) = access.decision_for(
                peer.ip(),
                Some(tunnel_storage::SecurityProtocol::from(route.config.kind)),
                route.config.listen_port,
            );
            rule.map(|index| format!("index:{index}"))
        });
    let link = state.active_links.register(ActiveLinkMetadata {
        owner: route.owner.clone(),
        path: route.runtime_path(),
        kind: if route.config.kind == PublicKind::Wss {
            ActiveLinkKind::PublicWss
        } else {
            ActiveLinkKind::PublicWs
        },
        transport,
        peer: Some(peer),
        provider,
        visitor: None,
        target: None,
        security_rule,
        public_route: true,
        endpoint_id: None,
        endpoint_path: None,
        can_limit: true,
    });
    link.as_ref().map(ActiveLink::establish);
    let limiter = BandwidthLimiter::default();
    let mut bandwidth =
        limiter.connection_with_override(None, link.as_ref().map(ActiveLink::bandwidth));
    let capacity = targets.len() * QUEUE_DEPTH;
    let (replies, mut output) = mpsc::channel(capacity);
    let mut inputs = Vec::with_capacity(targets.len());
    let mut tasks = JoinSet::new();
    for target in targets {
        let (send, receive) = mpsc::channel(QUEUE_DEPTH);
        inputs.push(send);
        tasks.spawn(target.forward(receive, replies.clone()));
    }
    drop(replies);

    let (mut sender, mut receiver) = socket.split();
    let (flush, mut control) = mpsc::channel(1);
    let receive = async {
        while let Some(message) = receiver.next().await {
            let payload = match message? {
                Message::Binary(payload) => payload,
                Message::Text(payload) => payload.into(),
                Message::Ping(_) => {
                    let _ = flush.try_send(());
                    continue;
                }
                Message::Close(_) => {
                    let _ = flush.try_send(());
                    return Ok(());
                }
                Message::Pong(_) | Message::Frame(_) => continue,
            };
            bandwidth.ingress.acquire(payload.len() as u64).await?;
            // 先取得全部队列名额，避免部分目标接收同一条消息。
            let pending =
                futures_util::future::try_join_all(inputs.iter().map(|input| input.reserve()));
            for permit in timeout(WRITE_TIMEOUT, pending)
                .await?
                .context("有业务目标已断开")?
            {
                permit.send(payload.clone());
            }
            if let Some(link) = &link {
                link.record(payload.len(), true);
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let send = async {
        loop {
            tokio::select! {
                biased;
                Some(()) = control.recv() => timeout(WRITE_TIMEOUT, sender.flush()).await??,
                response = output.recv() => {
                    let Some(response) = response else { return Ok(()); };
                    let size = response.len();
                    bandwidth.egress.acquire(size as u64).await?;
                    timeout(WRITE_TIMEOUT, sender.send(Message::Binary(response))).await??;
                    if let Some(link) = &link {
                        link.record(size, false);
                    }
                }
            }
        }
    };
    let watch_permissions = async {
        loop {
            permissions.changed().await?;
            ensure!(
                state
                    .db
                    .public_socket_ports_permitted(&route.owner, &route.config)
                    .await?,
                "WebSocket 入口端口授权已撤销"
            );
        }
    };
    let exchange = async {
        tokio::pin!(send);
        tokio::select! {
            biased;
            Some(target) = tasks.join_next(), if inputs.len() > 1 => {
                // 广播不能缺少成员。停止其余目标，限时发完已入队的回包，期间仍可撤权。
                tasks.abort_all();
                timeout(WRITE_TIMEOUT, send).await??;
                target?
            }
            result = receive => result,
            result = &mut send => result,
        }
    };
    let result = tokio::select! {
        biased;
        _ = ActiveLink::wait_closed(link.as_ref()) => Ok(()),
        _ = revoked.changed() => Ok(()),
        result = watch_permissions => result,
        result = exchange => result,
    };
    tasks.shutdown().await;
    // 发送关闭帧，向外部客户端结束会话；已收到关闭帧时完成握手。
    let _ = timeout(CLOSE_TIMEOUT, sender.close()).await;
    result
}
