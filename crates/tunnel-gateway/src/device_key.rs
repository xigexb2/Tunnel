//! 设备 key 引导只允许在独立的服务端认证 TLS 监听上执行。

use super::Tls;
use anyhow::{Context, Result, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{
            ErrorResponse, Request as UpgradeRequest, Response as UpgradeResponse,
        },
        http::{HeaderValue, StatusCode},
    },
};
use tunnel_protocol::{
    SUBPROTOCOL,
    device_key::{MAX_CSR_BYTES, PATH, Request, Response},
    valid_private_secret,
};
use tunnel_session::State;
use tunnel_transport::{self as wire, Io, Socket, TransportTokenGate};

const CONNECTIONS: usize = 64;
const SIGNATURES: usize = 8;
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const SIGN_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run(
    listener: TcpListener,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    token: TransportTokenGate,
) -> Result<()> {
    let connections = Arc::new(Semaphore::new(CONNECTIONS));
    let signatures = Arc::new(Semaphore::new(SIGNATURES));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (tcp, source) = result?;
                let Ok(connection) = connections.clone().try_acquire_owned() else { continue; };
                let state = state.clone();
                let token = token.clone();
                let signatures = signatures.clone();
                let config = tls.borrow().clone();
                tasks.spawn(async move {
                    let _connection = connection;
                    if accept(tcp, config, &state, &token, &signatures).await.is_err() {
                        tracing::debug!(%source, "设备 key 引导连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "设备 key 引导任务异常退出");
            },
        }
    }
}

async fn accept(
    tcp: TcpStream,
    config: Tls,
    state: &State,
    token: &TransportTokenGate,
    signatures: &Semaphore,
) -> Result<()> {
    ensure!(config.expires_at > tunnel_pki::now(), "服务端证书已过期");
    let stream = timeout(HANDSHAKE_TIMEOUT, async {
        let tls = TlsAcceptor::from(config.device_key).accept(tcp).await?;
        let tls: Box<dyn Io> = Box::new(tls);
        let limits = wire::limits()
            .max_frame_size(Some(MAX_REQUEST_BYTES))
            .max_message_size(Some(MAX_REQUEST_BYTES));
        let stream = accept_hdr_async_with_config(tls, upgrade, Some(limits)).await?;
        Ok::<_, anyhow::Error>(stream)
    })
    .await??;
    let mut socket = Socket::websocket(stream);
    let request = timeout(REQUEST_TIMEOUT, wire::receive(&mut socket)).await??;
    let response = match issue(state, signatures, request).await {
        Ok(cert) => Response::Issued {
            chain: cert.chain,
            expires_at: cert.expires,
            transport_token: token.active_for_device_key(),
        },
        Err(_) => Response::Rejected,
    };
    wire::send(&mut socket, &response).await
}

async fn issue(
    state: &State,
    signatures: &Semaphore,
    request: Request,
) -> Result<tunnel_storage::Issued> {
    ensure!(valid_private_secret(&request.device_key), "设备 key 无效");
    ensure!(
        !request.csr.is_empty() && request.csr.len() <= MAX_CSR_BYTES,
        "设备证书请求长度无效"
    );
    let _signature = signatures.try_acquire().context("设备证书签发忙")?;
    timeout(
        SIGN_TIMEOUT,
        state.db.issue_device_key(
            &state.issuer,
            &request.device_key,
            request.csr,
            request.refresh_only,
        ),
    )
    .await?
}

#[expect(clippy::result_large_err)]
fn upgrade(
    request: &UpgradeRequest,
    mut response: UpgradeResponse,
) -> std::result::Result<UpgradeResponse, ErrorResponse> {
    let mut protocols = request.headers().get_all("sec-websocket-protocol").iter();
    if request.uri().path() != PATH
        || request.uri().query().is_some()
        || protocols.next().is_none_or(|value| value != SUBPROTOCOL)
        || protocols.next().is_some()
    {
        let mut error = ErrorResponse::new(None);
        *error.status_mut() = StatusCode::FORBIDDEN;
        return Err(error);
    }
    response.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    Ok(response)
}
