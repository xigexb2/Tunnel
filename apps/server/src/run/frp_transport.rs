//! 识别 FRP 承载并将普通字节流或 yamux 子流交给控制入口
//!
//! 创建时间：2026-12-11T21:00:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use anyhow::{Context, Result, bail, ensure};
use std::{future::poll_fn, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::mpsc,
    time::{Instant, MissedTickBehavior, interval_at, timeout, timeout_at},
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::StatusCode,
        protocol::WebSocketConfig,
    },
};
use tokio_util::{
    compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt},
    sync::{CancellationToken, DropGuard},
};
use tunnel_transport::WsByteStream;
use uuid::Uuid;
use yamux::{Config, Connection, Mode};

mod mux_io;
mod tls;
use mux_io::MuxIo;
pub(super) use tls::{TlsPolicy, build_tls_config};
pub(super) use tunnel_transport::Io;

/// 承载识别和 TLS、WebSocket 握手合计允许的秒数
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// FRP v0.72.0 的 WebSocket 升级路径
const WEBSOCKET_PATH: &str = "/~!frp";
/// FRP 客户端可在标准 TLS ClientHello 前发送的兼容标记
const CUSTOM_TLS_FIRST_BYTE: u8 = 0x17;
/// 标准 TLS 握手记录类型
pub(super) const TLS_HANDSHAKE: u8 = 0x16;
/// 单条 WebSocket 消息和帧的最大字节数
const MAX_WEBSOCKET_PAYLOAD: usize = 6 * 1024 * 1024;
/// 每条 yamux 承载可并存的子流数
const MAX_MUX_STREAMS: usize = 256;
/// 每条 yamux 承载的接收窗口总字节上限
const MAX_MUX_RECEIVE_WINDOW: usize = MAX_MUX_STREAMS * 256 * 1024;
/// 空闲时轮询 yamux，驱动库内的 RTT 探测
const MUX_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// 关联同一条复用连接上的控制流和工作流，并允许关闭整个承载
#[derive(Clone)]
pub(super) struct Carrier {
    id: Uuid,
    stop: CancellationToken,
}

impl Carrier {
    /// 为新承载分配独立标识及取消令牌
    pub(super) fn new() -> Self {
        Self {
            id: Uuid::new_v4(),
            stop: CancellationToken::new(),
        }
    }

    /// 返回本机标识，供会话隔离工作流
    pub(super) fn id(&self) -> Uuid {
        self.id
    }

    /// 通知承载任务和其他等待者关闭连接
    pub(super) fn cancel(&self) {
        self.stop.cancel();
    }

    /// 在承载已关闭或被要求关闭时完成
    pub(super) async fn cancelled(&self) {
        self.stop.cancelled().await;
    }

    /// 让承载所有者退出时广播取消，包括任务中途被丢弃的情况
    pub(super) fn drop_guard(&self) -> DropGuard {
        self.stop.clone().drop_guard()
    }
}

/// 一条待 FRP 握手的字节流及其网络来源
pub(super) struct AcceptedStream {
    pub(super) io: Box<dyn Io>,
    pub(super) peer: SocketAddr,
    pub(super) local: SocketAddr,
    pub(super) carrier: Option<Carrier>,
    pub(super) peer_certificate: Option<String>,
    pub(super) cert_trusted_for_legacy: bool,
}

/// 当前物理连接的客户端证书指纹及匹配旧入口信任策略的结果。
#[derive(Clone)]
pub(super) struct PeerCertificate {
    pub(super) fingerprint: Option<String>,
    pub(super) cert_trusted_for_legacy: bool,
}

/// 已识别的承载字节流及其握手身份，升级 WebSocket 和拆分子流时保留归属。
struct TransportStream {
    io: Box<dyn Io>,
    certificate: PeerCertificate,
}

impl AcceptedStream {
    /// 转移字节流的所有权并附上承载标识，独立连接的标识为空
    pub(super) fn new(
        io: Box<dyn Io>,
        peer: SocketAddr,
        local: SocketAddr,
        carrier: Option<Carrier>,
        certificate: PeerCertificate,
    ) -> Self {
        Self {
            io,
            peer,
            local,
            carrier,
            peer_certificate: certificate.fingerprint,
            cert_trusted_for_legacy: certificate.cert_trusted_for_legacy,
        }
    }
}

/// TCP、TLS、WebSocket 及 KCP 共享的 FRP 接入选项
#[derive(Clone)]
pub(super) struct Transport {
    tls: TlsAcceptor,
    policy: TlsPolicy,
    force_tls: bool,
    tcp_mux: bool,
}

impl Transport {
    /// 使用指定 TLS 凭据并决定是否要求加密和 yamux 复用
    pub(super) fn new(policy: TlsPolicy, force_tls: bool, tcp_mux: bool) -> Self {
        Self {
            tls: TlsAcceptor::from(policy.config.clone()),
            policy,
            force_tls,
            tcp_mux,
        }
    }

    /// 共享协议入口只接收已登记实例，独立监听器仍沿用自身的接入策略。
    pub(super) fn managed_only(self) -> Self {
        Self::new(self.policy.managed_only(), true, self.tcp_mux)
    }

    /// 识别 TCP 上的承载协议并派发其 FRP 流
    ///
    /// 丢弃任务会关闭尚未移交的连接，复用承载被关闭时，其已移交子流结束
    pub(super) async fn serve_tcp(
        &self,
        io: Box<dyn Io>,
        peer: SocketAddr,
        local: SocketAddr,
        streams: mpsc::Sender<AcceptedStream>,
        websocket: bool,
        deadline: Instant,
    ) -> Result<()> {
        let io = timeout_at(deadline, self.detect_tcp(io, websocket))
            .await
            .context("FRP TCP 承载握手超时")??;
        self.serve_streams(io, peer, local, streams).await
    }

    /// 处理 KCP 字节流上的可选 TLS 和复用
    pub(super) async fn serve_kcp(
        &self,
        io: Box<dyn Io>,
        peer: SocketAddr,
        local: SocketAddr,
        streams: mpsc::Sender<AcceptedStream>,
    ) -> Result<()> {
        let io = timeout(HANDSHAKE_TIMEOUT, self.detect_tls(BufReader::new(io)))
            .await
            .context("FRP KCP 承载握手超时")??;
        self.serve_streams(io, peer, local, streams).await
    }

    /// 按首字节选择外层协议，再按 FRP 客户端的顺序解开 TLS 和 WebSocket
    async fn detect_tcp(&self, io: Box<dyn Io>, websocket: bool) -> Result<TransportStream> {
        if websocket {
            // websocket 先升级，再在帧内运行可选的 FRP TLS
            let websocket = accept_websocket(io).await?;
            return self.detect_tls(BufReader::new(websocket)).await;
        }
        let mut io = BufReader::new(io);
        match first_byte(&mut io).await? {
            TLS_HANDSHAKE | CUSTOM_TLS_FIRST_BYTE => {
                // wss 在标准 TLS 握手之后发送 HTTP 升级请求
                let TransportStream { io, certificate } = self.detect_tls(io).await?;
                let mut tls = BufReader::new(io);
                let io: Box<dyn Io> = if first_byte(&mut tls).await? == b'G' {
                    accept_websocket(Box::new(tls)).await?
                } else {
                    Box::new(tls)
                };
                Ok(TransportStream { io, certificate })
            }
            _ => self.plain(io),
        }
    }

    /// 去掉可选标记并握手，保留标准 TLS 和明文承载的首字节
    async fn detect_tls(&self, mut io: BufReader<Box<dyn Io>>) -> Result<TransportStream> {
        match first_byte(&mut io).await? {
            CUSTOM_TLS_FIRST_BYTE => io.consume(1),
            TLS_HANDSHAKE => {}
            _ => return self.plain(io),
        }
        let stream = self.tls.accept(io).await.context("FRP TLS 握手失败")?;
        let chain = stream.get_ref().1.peer_certificates().unwrap_or_default();
        Ok(TransportStream {
            certificate: self.policy.peer(chain),
            io: Box::new(stream),
        })
    }

    /// 在允许明文时移交流，保留承载识别预读的所有字节
    fn plain(&self, io: BufReader<Box<dyn Io>>) -> Result<TransportStream> {
        ensure!(!self.force_tls, "FRP 入口要求 TLS");
        Ok(TransportStream {
            io: Box::new(io),
            certificate: self.policy.peer(&[]),
        })
    }

    /// 移交单流或持续驱动复用连接，队列满时拒绝新流
    async fn serve_streams(
        &self,
        stream: TransportStream,
        peer: SocketAddr,
        local: SocketAddr,
        streams: mpsc::Sender<AcceptedStream>,
    ) -> Result<()> {
        let TransportStream { io, certificate } = stream;
        if !self.tcp_mux {
            return streams
                .try_send(AcceptedStream::new(io, peer, local, None, certificate))
                .map_err(|_| anyhow::anyhow!("FRP 接入队列不可用"));
        }

        let carrier = Carrier::new();
        let _cancel_on_exit = carrier.drop_guard();
        let mut config = Config::default();
        config
            .set_max_num_streams(MAX_MUX_STREAMS)
            .set_max_connection_receive_window(Some(MAX_MUX_RECEIVE_WINDOW));
        let mut connection = Connection::new(MuxIo::new(io).compat(), config, Mode::Server);
        let mut keepalive = interval_at(
            Instant::now() + MUX_KEEPALIVE_INTERVAL,
            MUX_KEEPALIVE_INTERVAL,
        );
        keepalive.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let stream = tokio::select! {
                _ = carrier.cancelled() => return Ok(()),
                _ = streams.closed() => return Ok(()),
                _ = keepalive.tick() => continue,
                next = poll_fn(|cx| connection.poll_next_inbound(cx)) => next,
            };
            let Some(stream) = stream.transpose().context("FRP yamux 承载中断")? else {
                return Ok(());
            };
            let stream = AcceptedStream::new(
                Box::new(stream.compat()),
                peer,
                local,
                Some(carrier.clone()),
                certificate.clone(),
            );
            match streams.try_send(stream) {
                Ok(()) => {}
                // 丢弃新子流会让 yamux 重置它，其他已移交子流可继续传输
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::debug!(%peer, "FRP 接入队列已满")
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
            }
            // yamux 使用 futures I/O，持续可读时主动遵循 Tokio 的任务预算
            tokio::task::consume_budget().await;
        }
    }
}

/// 预读流的首字节作承载识别，调用方决定是否消费
async fn first_byte(io: &mut BufReader<Box<dyn Io>>) -> Result<u8> {
    if let Some(byte) = io.fill_buf().await.context("读取 FRP 承载首字节")?.first() {
        return Ok(*byte);
    }
    bail!("FRP 承载在识别前关闭");
}

/// 在 FRP 路径完成升级，返回可承载 TLS 或 FRP 消息的连续字节流
async fn accept_websocket(io: Box<dyn Io>) -> Result<Box<dyn Io>> {
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WEBSOCKET_PAYLOAD))
        .max_frame_size(Some(MAX_WEBSOCKET_PAYLOAD))
        .write_buffer_size(0)
        .max_write_buffer_size(128 * 1024);
    let stream = accept_hdr_async_with_config(io, websocket_path, Some(config))
        .await
        .context("FRP WebSocket 升级失败")?;
    Ok(Box::new(WsByteStream::new(stream)))
}

/// 只允许客户端在 FRP 定义的 URL 路径升级
#[expect(
    clippy::result_large_err,
    reason = "Tungstenite 回调使用完整的 HTTP 错误响应"
)]
fn websocket_path(request: &Request, response: Response) -> Result<Response, ErrorResponse> {
    if request.uri().path() == WEBSOCKET_PATH {
        return Ok(response);
    }
    let mut error = ErrorResponse::new(None);
    *error.status_mut() = StatusCode::NOT_FOUND;
    Err(error)
}
