//! Dromara Neutrino Proxy 2.0.3 客户端接入的线协议和监听工具。
//!
//! Neutrino 使用独立于 Tunnel MessagePack 协议的长度帧。该模块只负责
//! 线协议、认证握手和连接生命周期，业务映射由服务端调用方接入统一端口池。

#![allow(clippy::module_name_repetitions)]

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, future::Future, net::SocketAddr, path::Path, pin::Pin, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
    task::JoinSet,
    time::{Duration, timeout},
};

pub const TYPE_HEARTBEAT: u8 = 0x01;
pub const TYPE_AUTH: u8 = 0x02;
pub const TYPE_CONNECT: u8 = 0x03;
pub const TYPE_DISCONNECT: u8 = 0x04;
pub const TYPE_TRANSFER: u8 = 0x05;
pub const TYPE_ERROR: u8 = 0x06;
pub const TYPE_UDP_CONNECT: u8 = 0x08;
pub const TYPE_UDP_DISCONNECT: u8 = 0x09;
pub const TYPE_UDP_TRANSFER: u8 = 0x10;

pub const DEFAULT_PLAIN_LISTEN: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 9655);
pub const DEFAULT_TLS_LISTEN: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 9656);
pub const DEFAULT_MAX_FRAME_LENGTH: usize = 2 * 1024 * 1024;
const FIXED_BODY_LENGTH: usize = 1 + 8 + 4;

/// Neutrino 入口配置。TLS 入口由调用方在此监听器上叠加服务端 TLS。
#[derive(Clone, Debug)]
pub struct NeutrinoConfig {
    pub enabled: bool,
    pub plain_listen: Option<SocketAddr>,
    pub tls_listen: Option<SocketAddr>,
    pub max_frame_length: usize,
}

impl Default for NeutrinoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            plain_listen: Some(DEFAULT_PLAIN_LISTEN),
            tls_listen: Some(DEFAULT_TLS_LISTEN),
            max_frame_length: DEFAULT_MAX_FRAME_LENGTH,
        }
    }
}

impl NeutrinoConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_frame_length >= FIXED_BODY_LENGTH,
            "中微子最大帧长度过小"
        );
        for address in [self.plain_listen, self.tls_listen].into_iter().flatten() {
            ensure!(address.port() != 0, "中微子监听端口不能为 0");
        }
        if let (Some(plain), Some(tls)) = (self.plain_listen, self.tls_listen) {
            ensure!(plain != tls, "中微子明文和 TLS 入口不能共用同一地址");
        }
        Ok(())
    }
}

/// 已绑定的中微子明文和 TLS TCP 监听器。
pub struct NeutrinoListeners {
    pub plain: Option<TcpListener>,
    pub tls: Option<TcpListener>,
}

impl NeutrinoListeners {
    pub async fn bind(config: &NeutrinoConfig) -> Result<Self> {
        config.validate()?;
        if !config.enabled {
            return Ok(Self {
                plain: None,
                tls: None,
            });
        }
        let plain = match config.plain_listen {
            Some(address) => Some(
                TcpListener::bind(address)
                    .await
                    .context("绑定中微子明文入口")?,
            ),
            None => None,
        };
        let tls = match config.tls_listen {
            Some(address) => match TcpListener::bind(address).await {
                Ok(listener) => Some(listener),
                Err(error) => {
                    drop(plain);
                    return Err(error).context("绑定中微子 TLS 入口");
                }
            },
            None => None,
        };
        Ok(Self { plain, tls })
    }
}

/// Neutrino 线协议消息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyMessage {
    pub message_type: u8,
    pub serial_number: i64,
    pub info: String,
    pub data: Vec<u8>,
}

impl ProxyMessage {
    pub fn new(message_type: u8) -> Self {
        Self {
            message_type,
            serial_number: 0,
            info: String::new(),
            data: Vec::new(),
        }
    }

    pub fn heartbeat() -> Self {
        Self::new(TYPE_HEARTBEAT)
    }

    pub fn auth(license_key: &str, client_id: &str) -> Self {
        let mut message = Self::new(TYPE_AUTH);
        message.info = if client_id.is_empty() {
            license_key.to_owned()
        } else {
            format!("{license_key},{client_id}")
        };
        message
    }

    pub fn auth_result(code: i32, message: &str, license_key: &str) -> Result<Self> {
        let info = serde_json::to_string(&AuthResult {
            code,
            msg: message,
            license_key,
        })?;
        Ok(Self {
            message_type: TYPE_AUTH,
            serial_number: 0,
            info,
            data: Vec::new(),
        })
    }

    pub fn error(code: i32, message: &str, detail: &str) -> Result<Self> {
        let info = serde_json::to_string(&ErrorResult {
            code,
            msg: message,
            info: detail,
        })?;
        Ok(Self {
            message_type: TYPE_ERROR,
            serial_number: 0,
            info,
            data: Vec::new(),
        })
    }
}

#[derive(Serialize)]
struct AuthResult<'a> {
    code: i32,
    msg: &'a str,
    #[serde(rename = "licenseKey")]
    license_key: &'a str,
}

#[derive(Serialize)]
struct ErrorResult<'a> {
    code: i32,
    msg: &'a str,
    info: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeutrinoAuth {
    pub license_key: String,
    pub client_id: String,
}

impl NeutrinoAuth {
    pub fn parse(info: &str) -> Result<Self> {
        let mut fields = info.splitn(2, ',');
        let license_key = fields.next().unwrap_or_default().trim();
        ensure!(!license_key.is_empty(), "中微子 license 为空");
        Ok(Self {
            license_key: license_key.to_owned(),
            client_id: fields.next().unwrap_or_default().trim().to_owned(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeutrinoIdentity {
    pub license_key: String,
    pub client_id: String,
    pub provider_id: String,
}

pub type AuthFuture = Pin<Box<dyn Future<Output = Result<NeutrinoIdentity>> + Send>>;

pub trait Authenticator: Send + Sync {
    fn authenticate(&self, auth: NeutrinoAuth) -> AuthFuture;
}

/// 从独立凭据文件读取中微子 license 与 Tunnel 提供端的绑定。
///
/// 每行格式为 `license_key,client_id,provider_id`，空行和 `#` 开头的行会跳过。
#[derive(Clone)]
pub struct StaticAuthenticator {
    entries: Arc<HashMap<(String, String), NeutrinoIdentity>>,
}

impl StaticAuthenticator {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path).context("读取中微子凭据文件")?;
        let mut entries = HashMap::new();
        for (line_number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<_> = line.split(',').map(str::trim).collect();
            ensure!(
                fields.len() == 3,
                "中微子凭据第 {} 行格式无效",
                line_number + 1
            );
            ensure!(
                fields.iter().all(|field| !field.is_empty()),
                "中微子凭据第 {} 行包含空字段",
                line_number + 1
            );
            let identity = NeutrinoIdentity {
                license_key: fields[0].to_owned(),
                client_id: fields[1].to_owned(),
                provider_id: fields[2].to_owned(),
            };
            entries.insert((fields[0].to_owned(), fields[1].to_owned()), identity);
        }
        ensure!(!entries.is_empty(), "中微子凭据文件为空");
        Ok(Self {
            entries: Arc::new(entries),
        })
    }
}

impl Authenticator for StaticAuthenticator {
    fn authenticate(&self, auth: NeutrinoAuth) -> AuthFuture {
        let result = self
            .entries
            .get(&(auth.license_key.clone(), auth.client_id.clone()))
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("中微子凭据无效"));
        Box::pin(async move { result })
    }
}

impl<F, Fut> Authenticator for F
where
    F: Fn(NeutrinoAuth) -> Fut + Send + Sync,
    Fut: Future<Output = Result<NeutrinoIdentity>> + Send + 'static,
{
    fn authenticate(&self, auth: NeutrinoAuth) -> AuthFuture {
        Box::pin(self(auth))
    }
}

pub type MessageFuture = Pin<Box<dyn Future<Output = Result<Vec<ProxyMessage>>> + Send>>;

pub trait MessageHandler: Send + Sync {
    fn handle(&self, identity: NeutrinoIdentity, message: ProxyMessage) -> MessageFuture;
}

impl<F, Fut> MessageHandler for F
where
    F: Fn(NeutrinoIdentity, ProxyMessage) -> Fut + Send + Sync,
    Fut: Future<Output = Result<Vec<ProxyMessage>>> + Send + 'static,
{
    fn handle(&self, identity: NeutrinoIdentity, message: ProxyMessage) -> MessageFuture {
        Box::pin(self(identity, message))
    }
}

/// 对单个中微子客户端连接执行认证、心跳和消息分发。
pub async fn serve_connection<S>(
    mut stream: S,
    max_frame_length: usize,
    authenticator: Arc<dyn Authenticator>,
    handler: Arc<dyn MessageHandler>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    const AUTH_TIMEOUT: Duration = Duration::from_secs(20);
    const IO_TIMEOUT: Duration = Duration::from_secs(120);
    const HANDLER_TIMEOUT: Duration = Duration::from_secs(120);
    let first = timeout(AUTH_TIMEOUT, read_message(&mut stream, max_frame_length))
        .await
        .context("中微子认证读取超时")??;
    ensure!(first.message_type == TYPE_AUTH, "中微子连接首帧必须是 AUTH");
    let auth = NeutrinoAuth::parse(&first.info)?;
    let identity = match authenticator.authenticate(auth.clone()).await {
        Ok(identity) => identity,
        Err(error) => {
            let message = ProxyMessage::auth_result(1, &error.to_string(), &auth.license_key)?;
            timeout(IO_TIMEOUT, write_message(&mut stream, &message))
                .await
                .context("中微子认证响应超时")??;
            return Err(error);
        }
    };
    let response = ProxyMessage::auth_result(0, "auth success!", &auth.license_key)?;
    timeout(IO_TIMEOUT, write_message(&mut stream, &response))
        .await
        .context("中微子认证响应超时")??;
    loop {
        let message = timeout(IO_TIMEOUT, read_message(&mut stream, max_frame_length))
            .await
            .context("中微子连接空闲超时")??;
        if message.message_type == TYPE_HEARTBEAT {
            let heartbeat = ProxyMessage::heartbeat();
            timeout(IO_TIMEOUT, write_message(&mut stream, &heartbeat))
                .await
                .context("中微子心跳响应超时")??;
            continue;
        }
        let responses = timeout(HANDLER_TIMEOUT, handler.handle(identity.clone(), message))
            .await
            .context("中微子业务处理超时")??;
        for response in responses {
            timeout(IO_TIMEOUT, write_message(&mut stream, &response))
                .await
                .context("中微子业务响应超时")??;
        }
    }
}

/// 接管一个中微子 TCP 监听器。每条连接拥有独立的认证和消息任务。
pub async fn run_listener(
    listener: TcpListener,
    max_frame_length: usize,
    authenticator: Arc<dyn Authenticator>,
    handler: Arc<dyn MessageHandler>,
) -> Result<()> {
    const MAX_CONNECTIONS: usize = 1024;
    let mut tasks = JoinSet::new();
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted.context("接受中微子连接")?;
                let Ok(permit) = connections.clone().try_acquire_owned() else {
                    tracing::warn!(%peer, "中微子连接达到并发上限");
                    continue;
                };
                let authenticator = authenticator.clone();
                let handler = handler.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = serve_connection(stream, max_frame_length, authenticator, handler).await {
                        tracing::debug!(%peer, %error, "中微子客户端连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => {
                if let Err(error) = result {
                    tracing::error!(%error, "中微子连接任务异常退出");
                }
            }
        }
    }
}

pub async fn read_message<R>(reader: &mut R, max_frame_length: usize) -> Result<ProxyMessage>
where
    R: AsyncRead + Unpin,
{
    let body_length = reader.read_u32().await.context("读取中微子帧长度")? as usize;
    ensure!(body_length >= FIXED_BODY_LENGTH, "中微子帧长度不足");
    ensure!(body_length <= max_frame_length, "中微子帧超过长度上限");
    let message_type = reader.read_u8().await?;
    let serial_number = reader.read_i64().await?;
    let info_length = reader.read_u32().await? as usize;
    ensure!(
        info_length <= body_length - FIXED_BODY_LENGTH,
        "中微子 info 长度无效"
    );
    let mut info_bytes = vec![0; info_length];
    reader.read_exact(&mut info_bytes).await?;
    let data_length = body_length - FIXED_BODY_LENGTH - info_length;
    let mut data = vec![0; data_length];
    reader.read_exact(&mut data).await?;
    let info = String::from_utf8(info_bytes).context("中微子 info 不是 UTF-8")?;
    Ok(ProxyMessage {
        message_type,
        serial_number,
        info,
        data,
    })
}

pub async fn write_message<W>(writer: &mut W, message: &ProxyMessage) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let info = message.info.as_bytes();
    let body_length = FIXED_BODY_LENGTH
        .checked_add(info.len())
        .and_then(|length| length.checked_add(message.data.len()))
        .context("中微子帧长度溢出")?;
    ensure!(
        body_length <= DEFAULT_MAX_FRAME_LENGTH,
        "中微子帧超过默认长度上限"
    );
    writer.write_u32(body_length as u32).await?;
    writer.write_u8(message.message_type).await?;
    writer.write_i64(message.serial_number).await?;
    writer.write_u32(info.len() as u32).await?;
    writer.write_all(info).await?;
    writer.write_all(&message.data).await?;
    writer.flush().await?;
    Ok(())
}

/// 解析中微子 UDP 消息中的 JSON 信息。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UdpBaseInfo {
    #[serde(rename = "visitorId")]
    pub visitor_id: String,
    #[serde(rename = "visitorIp")]
    pub visitor_ip: Option<String>,
    #[serde(rename = "visitorPort")]
    pub visitor_port: Option<u16>,
    #[serde(rename = "serverPort")]
    pub server_port: u16,
    #[serde(rename = "targetIp")]
    pub target_ip: String,
    #[serde(rename = "targetPort")]
    pub target_port: u16,
    #[serde(rename = "proxyResponses")]
    pub proxy_responses: Option<u16>,
    #[serde(rename = "proxyTimeoutMs")]
    pub proxy_timeout_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn round_trip_message() {
        let (mut left, mut right) = duplex(4096);
        let expected = ProxyMessage {
            message_type: TYPE_TRANSFER,
            serial_number: 42,
            info: "visitor".to_owned(),
            data: b"payload".to_vec(),
        };
        let to_send = expected.clone();
        let sender = tokio::spawn(async move { write_message(&mut left, &to_send).await });
        let actual = read_message(&mut right, DEFAULT_MAX_FRAME_LENGTH)
            .await
            .unwrap();
        sender.await.unwrap().unwrap();
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn auth_requires_license() {
        assert!(NeutrinoAuth::parse(",client").is_err());
        assert_eq!(
            NeutrinoAuth::parse("license,client").unwrap().client_id,
            "client"
        );
    }
}
