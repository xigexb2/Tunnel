//! 管理 HTTP/3 终止复用传输限额，并将请求交给管理服务。

use super::{
    HANDSHAKE_TIMEOUT, IO_TIMEOUT, Incoming, MAX_CONNECTIONS, MAX_REQUESTS, ReleasableSocket,
    RequestBody, bind_endpoint, request_length, send_response, serve_requests, server_config,
};
use crate::{Tls, global_security_allows};
use anyhow::{Context, Result};
use h3::error::Code;
use hyper::{
    Request, Response, Version,
    body::{Body, Bytes},
};
use quinn::Endpoint;
use rustls::ServerConfig;
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tunnel_session::State;
use tunnel_storage::SecurityProtocol;

// 管理 SSE 每 12 秒产生保活帧，为应用调度保留余量。
const RESPONSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// 提供设备领证与管理 API 的 PQC HTTP/3 监听器
pub struct AdminHttp3 {
    endpoint: Endpoint,
    socket: Arc<ReleasableSocket>,
    certificate: watch::Receiver<Tls>,
}

impl AdminHttp3 {
    /// 绑定 UDP 地址并载入当前网关证书，用于尚未取得证书的设备请求
    pub fn bind(address: SocketAddr, mut certificate: watch::Receiver<Tls>) -> Result<Self> {
        let tls = admin_tls(&certificate.borrow_and_update())?;
        let (endpoint, socket) = bind_endpoint(address, &tls).context("绑定管理 HTTP/3 入口")?;
        tracing::info!(address = %endpoint.local_addr()?, "管理 HTTP/3 入口已绑定");
        Ok(Self {
            endpoint,
            socket,
            certificate,
        })
    }

    /// 应用连接和请求限额，将请求和实际来源交给上层服务认证
    ///
    /// 证书更新只影响新握手，取消监听任务会关闭 QUIC 并释放 UDP 端口
    pub async fn run<F, Fut, B>(mut self, state: Arc<State>, service: F) -> Result<()>
    where
        F: Fn(Request<RequestBody>, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response<B>> + Send + 'static,
        B: Body<Data = Bytes> + Unpin + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>> + Send,
    {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let requests = Arc::new(Semaphore::new(MAX_REQUESTS));
        let mut tasks = JoinSet::new();
        let mut expires = self.certificate.borrow().expires_at;
        loop {
            tokio::select! {
                biased;
                changed = self.certificate.changed() => {
                    changed.context("管理 HTTP/3 证书发布已停止")?;
                    let tls = self.certificate.borrow_and_update();
                    self.endpoint.set_server_config(Some(server_config(&admin_tls(&tls)?)?));
                    expires = tls.expires_at;
                }
                Some(result) = tasks.join_next() => if let Err(error) = result {
                    tracing::error!(%error, "管理 HTTP/3 任务异常退出");
                },
                incoming = self.endpoint.accept() => {
                    let incoming = incoming.context("管理 HTTP/3 入口已关闭")?;
                    // 先验证回程地址，限制初次握手产生的流量和资源占用。
                    if incoming.may_retry() {
                        if let Err(error) = incoming.retry() {
                            tracing::debug!(%error, "无法验证管理 HTTP/3 客户端地址");
                        }
                        continue;
                    }
                    let source = incoming.remote_address();
                    let local_port = self.endpoint.local_addr()?.port();
                    if !global_security_allows(&state, source.ip(), SecurityProtocol::Udp, local_port).await? {
                        tracing::debug!(source = %source, local_port, "全局安全组拒绝管理 HTTP/3 入口连接");
                        incoming.refuse();
                        continue;
                    }
                    let Ok(permit) = connections.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    if expires <= tunnel_pki::now() {
                        incoming.refuse();
                        continue;
                    }
                    let connecting = match incoming.accept() {
                        Ok(connecting) => connecting,
                        Err(error) => {
                            tracing::debug!(%error, "管理 HTTP/3 握手未接受");
                            continue;
                        }
                    };
                    let requests = requests.clone();
                    let service = service.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let result = async {
                            let connection = timeout(HANDSHAKE_TIMEOUT, connecting).await??;
                            let peer = connection.remote_address();
                            serve_requests(connection, peer, expires, requests, move |incoming| {
                                request(incoming, peer, service.clone())
                            })
                            .await
                        }
                        .await;
                        if let Err(error) = result {
                            tracing::debug!(%error, "管理 HTTP/3 连接已结束");
                        }
                    });
                }
            }
        }
    }
}

impl Drop for AdminHttp3 {
    fn drop(&mut self) {
        self.endpoint.close(0_u8.into(), b"");
        self.socket.release();
    }
}

fn admin_tls(tls: &Tls) -> Result<ServerConfig> {
    // 首次领证前只验证网关证书，设备凭据由请求处理器验证。
    let mut config = ServerConfig::builder_with_provider(tunnel_pki::pqc_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(tls.authenticated.cert_resolver.clone());
    config.send_tls13_tickets = 0;
    Ok(config)
}

async fn request<F, Fut, B>(resolver: Incoming, peer: SocketAddr, service: F) -> Result<()>
where
    F: FnOnce(Request<RequestBody>, SocketAddr) -> Fut,
    Fut: Future<Output = Response<B>>,
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (mut request, stream) = timeout(IO_TIMEOUT, resolver.resolve_request()).await??;
    *request.version_mut() = Version::HTTP_3;
    let (mut reply, input) = stream.split();
    let length = match request_length(&request) {
        Ok(length) => length,
        Err(status) => {
            timeout(
                IO_TIMEOUT,
                reply.send_response(Response::builder().status(status).body(())?),
            )
            .await??;
            timeout(IO_TIMEOUT, reply.finish()).await??;
            return Ok(());
        }
    };
    let response = service(request.map(|()| RequestBody::new(input, length)), peer).await;
    if let Err(error) = send_response(&mut reply, response, RESPONSE_IDLE_TIMEOUT).await {
        reply.stop_stream(Code::H3_INTERNAL_ERROR);
        return Err(error);
    }
    timeout(IO_TIMEOUT, reply.finish()).await??;
    Ok(())
}
