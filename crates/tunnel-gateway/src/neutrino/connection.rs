//! 连接角色分发及跨监听器的共享限额

use super::{
    Authenticator, InboundMessage, NeutrinoAuth, NeutrinoIdentity, ProxyMessage, TYPE_AUTH,
    TYPE_CONNECT, TYPE_UDP_CONNECT,
    wire::{FrameDecoder, validate_frame_limit, write_with_limit},
};
use anyhow::{Context, Result, bail, ensure};
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc};
use tokio::{
    io::{self, AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Duration, timeout},
};

const MAX_CONNECTIONS: usize = 1024;
const READ_BUDGET_BYTES: usize = 32 * 1024 * 1024;
const FIRST_MESSAGE_TIMEOUT: Duration = Duration::from_secs(20);
const AUTH_TIMEOUT: Duration = Duration::from_secs(20);
const AUTH_INFO_LIMIT: usize = 4096;
// 首帧及控制帧只承载身份、映射信息和心跳，业务载荷使用工作帧。
const SESSION_FRAME_LIMIT: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(120);

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}
type BoxedStream = Box<dyn Stream>;

pub type NeutrinoSessionFuture<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

/// 业务接管已认证的控制连接，或验证待关联的工作连接
pub trait NeutrinoHandler: Send + Sync {
    fn serve_control(
        &self,
        connection: NeutrinoConnection,
        identity: NeutrinoIdentity,
    ) -> NeutrinoSessionFuture<'_>;

    fn serve_work(
        &self,
        connection: NeutrinoConnection,
        first: InboundMessage,
    ) -> NeutrinoSessionFuture<'_>;
}

/// 同一网关代次的所有中微子入口共享此实例
pub struct NeutrinoRuntime {
    max_frame_length: usize,
    read_budget: Arc<Semaphore>,
    connections: Arc<Semaphore>,
}

/// 从接收连接到释放最后一个读写半部期间持有连接名额
pub struct NeutrinoConnectionPermit {
    _permit: OwnedSemaphorePermit,
}

impl NeutrinoRuntime {
    pub fn new(max_frame_length: usize) -> Result<Self> {
        validate_frame_limit(max_frame_length)?;
        Ok(Self {
            max_frame_length,
            read_budget: Arc::new(Semaphore::new(READ_BUDGET_BYTES)),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    /// 监听器在启动握手或连接任务前申请一个名额
    pub fn try_acquire_connection(&self) -> Option<NeutrinoConnectionPermit> {
        let permit = self.connections.clone().try_acquire_owned().ok()?;
        Some(NeutrinoConnectionPermit { _permit: permit })
    }

    /// 首个 AUTH 认证控制连接。TCP 和 UDP 工作连接由业务层关联到控制连接
    pub async fn serve_connection<S>(
        &self,
        stream: S,
        peer: SocketAddr,
        permit: NeutrinoConnectionPermit,
        authenticator: &dyn Authenticator,
        handler: &dyn NeutrinoHandler,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let permit = Arc::new(permit);
        let stream: BoxedStream = Box::new(stream);
        let (reader, writer) = io::split(stream);
        let mut connection = NeutrinoConnection {
            peer,
            reader: NeutrinoReader {
                reader,
                decoder: FrameDecoder::default(),
                max_frame_length: self.max_frame_length,
                read_budget: self.read_budget.clone(),
                _permit: permit.clone(),
            },
            writer: NeutrinoWriter {
                writer,
                max_frame_length: self.max_frame_length,
                failed: false,
                _permit: permit,
            },
        };
        let first = timeout(
            FIRST_MESSAGE_TIMEOUT,
            connection.reader.read_session_message(),
        )
        .await
        .context("等待中微子首帧超时")??;
        match first.message_type {
            TYPE_AUTH => {
                let auth = if first.data.is_empty() && first.info.len() <= AUTH_INFO_LIMIT {
                    NeutrinoAuth::parse(&first.info)
                } else {
                    Err(anyhow::anyhow!("中微子 AUTH 帧格式无效"))
                };
                let identity = match auth {
                    Ok(auth) => timeout(AUTH_TIMEOUT, authenticator.authenticate(auth))
                        .await
                        .context("验证中微子凭据超时")
                        .and_then(std::convert::identity),
                    Err(error) => Err(error),
                };
                drop(first);
                match identity {
                    Ok(identity) => handler.serve_control(connection, identity).await,
                    Err(_) => {
                        let response = ProxyMessage::auth_result(1, "auth failed", "")?;
                        connection.writer.write_message(&response).await?;
                        bail!("中微子控制连接认证失败")
                    }
                }
            }
            TYPE_CONNECT | TYPE_UDP_CONNECT => handler.serve_work(connection, first).await,
            _ => bail!("中微子连接首帧类型无效"),
        }
    }
}

/// 中微子连接的两端可分别用于读帧和发送消息
pub struct NeutrinoConnection {
    pub peer: SocketAddr,
    pub reader: NeutrinoReader,
    pub writer: NeutrinoWriter,
}

pub struct NeutrinoReader {
    reader: ReadHalf<BoxedStream>,
    decoder: FrameDecoder,
    max_frame_length: usize,
    read_budget: Arc<Semaphore>,
    _permit: Arc<NeutrinoConnectionPermit>,
}

impl NeutrinoReader {
    /// 读取被取消时保留帧进度，后续调用继续同一帧
    pub async fn read_message(&mut self) -> Result<InboundMessage> {
        self.read_with_limit(self.max_frame_length).await
    }

    /// 首帧和已建立的控制连接在分配载荷前应用会话帧长度上限。
    pub(super) async fn read_session_message(&mut self) -> Result<InboundMessage> {
        self.read_with_limit(self.max_frame_length.min(SESSION_FRAME_LIMIT))
            .await
    }

    async fn read_with_limit(&mut self, max_frame_length: usize) -> Result<InboundMessage> {
        self.decoder
            .read(&mut self.reader, max_frame_length, Some(&self.read_budget))
            .await
    }
}

pub struct NeutrinoWriter {
    writer: WriteHalf<BoxedStream>,
    max_frame_length: usize,
    failed: bool,
    _permit: Arc<NeutrinoConnectionPermit>,
}

impl NeutrinoWriter {
    /// 写帧失败或取消后，该连接不能继续发送其他帧
    pub async fn write_message(&mut self, message: &ProxyMessage) -> Result<()> {
        ensure!(!self.failed, "中微子帧写入已经终止");
        self.failed = true;
        timeout(
            IO_TIMEOUT,
            write_with_limit(&mut self.writer, message, self.max_frame_length),
        )
        .await
        .context("写入中微子帧超时")??;
        self.failed = false;
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.failed = true;
        timeout(IO_TIMEOUT, self.writer.shutdown())
            .await
            .context("关闭中微子写入超时")??;
        Ok(())
    }
}
