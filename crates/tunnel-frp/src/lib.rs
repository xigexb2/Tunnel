#![forbid(unsafe_code)]

//! FRP v0.72 wire messages used by the Tunnel compatibility listener.
//!
//! The module intentionally keeps the protocol codec independent from the
//! Tunnel session state. The server can authenticate and negotiate a client
//! before handing proxy lifecycle events to the gateway adapter.

use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::{fmt, io};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_V1_PAYLOAD: usize = 64 * 1024;
const MAX_V2_PAYLOAD: usize = 64 * 1024;
const V2_MAGIC: &[u8] = b"FRP\0\x02\r\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireProtocol {
    V1,
    V2,
}

impl Default for WireProtocol {
    fn default() -> Self {
        Self::V1
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("FRP connection closed")]
    Closed,
    #[error("FRP I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("FRP JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unknown FRP v1 message type {0:?}")]
    UnknownV1Type(u8),
    #[error("unknown FRP v2 message type {0}")]
    UnknownV2Type(u16),
    #[error("FRP frame payload is too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("FRP frame has unsupported flags {0}")]
    UnsupportedFlags(u16),
    #[error("FRP v2 magic is invalid")]
    InvalidMagic,
    #[error("FRP message type mismatch")]
    MessageTypeMismatch,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Login {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub privilege_key: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub metas: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub pool_count: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginResp {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NewProxy {
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub proxy_type: String,
    #[serde(default)]
    pub use_encryption: bool,
    #[serde(default)]
    pub use_compression: bool,
    #[serde(default)]
    pub bandwidth_limit: String,
    #[serde(default)]
    pub bandwidth_limit_mode: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub group_key: String,
    #[serde(default)]
    pub metas: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub annotations: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub remote_port: i32,
    #[serde(default)]
    pub custom_domains: Vec<String>,
    #[serde(default)]
    pub subdomain: String,
    #[serde(default)]
    pub locations: Vec<String>,
    #[serde(default)]
    pub http_user: String,
    #[serde(default)]
    pub http_pwd: String,
    #[serde(default)]
    pub host_header_rewrite: String,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub response_headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub route_by_http_user: String,
    #[serde(default)]
    pub sk: String,
    #[serde(default)]
    pub allow_users: Vec<String>,
    #[serde(default)]
    pub multiplexer: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NewProxyResp {
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub remote_addr: String,
    #[serde(default)]
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloseProxy {
    #[serde(default)]
    pub proxy_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NewWorkConn {
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub privilege_key: String,
    #[serde(default)]
    pub timestamp: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StartWorkConn {
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub src_addr: String,
    #[serde(default)]
    pub dst_addr: String,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub error: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ping {
    #[serde(default)]
    pub privilege_key: String,
    #[serde(default)]
    pub timestamp: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pong {
    #[serde(default)]
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReqWorkConn {}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientHello {
    #[serde(default)]
    pub bootstrap: BootstrapInfo,
    #[serde(default)]
    pub capabilities: ClientCapabilities,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapInfo {
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub tcp_mux: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientCapabilities {
    #[serde(default)]
    pub message: MessageCapabilities,
    #[serde(default)]
    pub crypto: CryptoCapabilities,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageCapabilities {
    #[serde(default)]
    pub codecs: Vec<String>,
    #[serde(default)]
    pub udp_packet_codecs: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CryptoCapabilities {
    #[serde(default)]
    pub algorithms: Vec<String>,
    #[serde(default)]
    pub client_random: Vec<u8>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerHello {
    #[serde(default)]
    pub selected: ServerSelection,
    #[serde(default)]
    pub error: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerSelection {
    #[serde(default)]
    pub message: MessageSelection,
    #[serde(default)]
    pub crypto: CryptoSelection,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageSelection {
    #[serde(default)]
    pub codec: String,
    #[serde(default)]
    pub udp_packet_codec: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CryptoSelection {
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub server_random: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Login(Login),
    LoginResp(LoginResp),
    NewProxy(NewProxy),
    NewProxyResp(NewProxyResp),
    CloseProxy(CloseProxy),
    NewWorkConn(NewWorkConn),
    ReqWorkConn(ReqWorkConn),
    StartWorkConn(StartWorkConn),
    Ping(Ping),
    Pong(Pong),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MessageType {
    Login,
    LoginResp,
    NewProxy,
    NewProxyResp,
    CloseProxy,
    NewWorkConn,
    ReqWorkConn,
    StartWorkConn,
    Ping,
    Pong,
}

impl MessageType {
    fn v1(self) -> u8 {
        match self {
            Self::Login => b'o',
            Self::LoginResp => b'1',
            Self::NewProxy => b'p',
            Self::NewProxyResp => b'2',
            Self::CloseProxy => b'c',
            Self::NewWorkConn => b'w',
            Self::ReqWorkConn => b'r',
            Self::StartWorkConn => b's',
            Self::Ping => b'h',
            Self::Pong => b'4',
        }
    }

    fn v2(self) -> u16 {
        match self {
            Self::Login => 1,
            Self::LoginResp => 2,
            Self::NewProxy => 3,
            Self::NewProxyResp => 4,
            Self::CloseProxy => 5,
            Self::NewWorkConn => 6,
            Self::ReqWorkConn => 7,
            Self::StartWorkConn => 8,
            Self::Ping => 11,
            Self::Pong => 12,
        }
    }

    fn from_v1(value: u8) -> Option<Self> {
        Some(match value {
            b'o' => Self::Login,
            b'1' => Self::LoginResp,
            b'p' => Self::NewProxy,
            b'2' => Self::NewProxyResp,
            b'c' => Self::CloseProxy,
            b'w' => Self::NewWorkConn,
            b'r' => Self::ReqWorkConn,
            b's' => Self::StartWorkConn,
            b'h' => Self::Ping,
            b'4' => Self::Pong,
            _ => return None,
        })
    }

    fn from_v2(value: u16) -> Option<Self> {
        Some(match value {
            1 => Self::Login,
            2 => Self::LoginResp,
            3 => Self::NewProxy,
            4 => Self::NewProxyResp,
            5 => Self::CloseProxy,
            6 => Self::NewWorkConn,
            7 => Self::ReqWorkConn,
            8 => Self::StartWorkConn,
            11 => Self::Ping,
            12 => Self::Pong,
            _ => return None,
        })
    }
}

#[derive(Debug)]
pub struct FrpCodec<S> {
    stream: S,
    protocol: WireProtocol,
    v2_magic_consumed: bool,
}

impl<S> FrpCodec<S> {
    pub fn new(stream: S, protocol: WireProtocol) -> Self {
        Self {
            stream,
            protocol,
            v2_magic_consumed: false,
        }
    }

    pub fn protocol(&self) -> WireProtocol {
        self.protocol
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// 标记 v2 首部已经由完整连接消费。
    pub fn mark_v2_magic_consumed(&mut self) {
        self.v2_magic_consumed = true;
    }
}

impl<S> FrpCodec<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub async fn read_message(&mut self) -> Result<Message, Error> {
        if self.protocol == WireProtocol::V2 && !self.v2_magic_consumed {
            let mut magic = [0; V2_MAGIC.len()];
            self.stream.read_exact(&mut magic).await?;
            if magic != V2_MAGIC {
                return Err(Error::InvalidMagic);
            }
            self.v2_magic_consumed = true;
        }
        match self.protocol {
            WireProtocol::V1 => self.read_v1().await,
            WireProtocol::V2 => self.read_v2().await,
        }
    }

    pub async fn write_v2_magic(&mut self) -> Result<(), Error> {
        ensure_protocol(self.protocol, WireProtocol::V2)?;
        self.stream.write_all(V2_MAGIC).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn write_message(&mut self, message: &Message) -> Result<(), Error> {
        match self.protocol {
            WireProtocol::V1 => self.write_v1(message).await,
            WireProtocol::V2 => self.write_v2(message).await,
        }
    }

    async fn read_v1(&mut self) -> Result<Message, Error> {
        let mut ty = [0; 1];
        self.stream.read_exact(&mut ty).await?;
        let mut length = [0; 8];
        self.stream.read_exact(&mut length).await?;
        let length = u64::from_be_bytes(length);
        if length > MAX_V1_PAYLOAD as u64 {
            return Err(Error::FrameTooLarge(length as usize));
        }
        let mut payload = vec![0; length as usize];
        self.stream.read_exact(&mut payload).await?;
        decode_json(
            MessageType::from_v1(ty[0]).ok_or(Error::UnknownV1Type(ty[0]))?,
            &payload,
        )
    }

    async fn write_v1(&mut self, message: &Message) -> Result<(), Error> {
        let (ty, payload) = encode_json(message)?;
        if payload.len() > MAX_V1_PAYLOAD {
            return Err(Error::FrameTooLarge(payload.len()));
        }
        self.stream.write_all(&[ty.v1()]).await?;
        self.stream
            .write_all(&(payload.len() as u64).to_be_bytes())
            .await?;
        self.stream.write_all(&payload).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn read_v2(&mut self) -> Result<Message, Error> {
        loop {
            let (frame_type, payload) = self.read_v2_frame().await?;
            if frame_type == 1 {
                let _: ClientHello = serde_json::from_slice(&payload)?;
                let hello = ServerHello {
                    selected: ServerSelection {
                        message: MessageSelection {
                            codec: "json".into(),
                            udp_packet_codec: String::new(),
                        },
                        crypto: CryptoSelection::default(),
                    },
                    error: String::new(),
                };
                self.write_v2_control_frame(2, &serde_json::to_vec(&hello)?)
                    .await?;
                continue;
            }
            if frame_type != 16 {
                return Err(Error::MessageTypeMismatch);
            }
            let payload = payload;
            if payload.len() < 2 {
                return Err(Error::MessageTypeMismatch);
            }
            let message_ty = u16::from_be_bytes([payload[0], payload[1]]);
            return decode_json(
                MessageType::from_v2(message_ty).ok_or(Error::UnknownV2Type(message_ty))?,
                &payload[2..],
            );
        }
    }

    async fn read_v2_frame(&mut self) -> Result<(u16, Vec<u8>), Error> {
        let mut header = [0; 8];
        self.stream.read_exact(&mut header).await?;
        let ty = u16::from_be_bytes([header[0], header[1]]);
        let flags = u16::from_be_bytes([header[2], header[3]]);
        if flags != 0 {
            return Err(Error::UnsupportedFlags(flags));
        }
        let length = u32::from_be_bytes(header[4..8].try_into().expect("header length")) as usize;
        if length > MAX_V2_PAYLOAD {
            return Err(Error::FrameTooLarge(length));
        }
        let mut payload = vec![0; length];
        self.stream.read_exact(&mut payload).await?;
        Ok((ty, payload))
    }

    async fn write_v2_control_frame(
        &mut self,
        frame_type: u16,
        payload: &[u8],
    ) -> Result<(), Error> {
        if payload.len() > MAX_V2_PAYLOAD {
            return Err(Error::FrameTooLarge(payload.len()));
        }
        self.stream.write_all(&frame_type.to_be_bytes()).await?;
        self.stream.write_all(&0u16.to_be_bytes()).await?;
        self.stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .await?;
        self.stream.write_all(payload).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn write_v2(&mut self, message: &Message) -> Result<(), Error> {
        let (ty, json) = encode_json(message)?;
        let mut payload = Vec::with_capacity(json.len() + 2);
        payload.extend_from_slice(&ty.v2().to_be_bytes());
        payload.extend_from_slice(&json);
        if payload.len() > MAX_V2_PAYLOAD {
            return Err(Error::FrameTooLarge(payload.len()));
        }
        self.stream.write_all(&16u16.to_be_bytes()).await?;
        self.stream.write_all(&0u16.to_be_bytes()).await?;
        self.stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .await?;
        self.stream.write_all(&payload).await?;
        self.stream.flush().await?;
        Ok(())
    }
}

/// 已完成 v2 ClientHello/ServerHello 协商后的只读解码路径。
///
/// 控制连接会在首帧协商后拆分 TCP 读写方向，避免等待客户端消息时阻塞
/// 服务端发送 ReqWorkConn。该路径只读取消息帧，不再处理握手帧。
impl<S> FrpCodec<S>
where
    S: AsyncRead + Unpin,
{
    pub async fn read_message_after_handshake(&mut self) -> Result<Message, Error> {
        match self.protocol {
            WireProtocol::V1 => {
                let mut ty = [0; 1];
                self.stream.read_exact(&mut ty).await?;
                let mut length = [0; 8];
                self.stream.read_exact(&mut length).await?;
                let length = u64::from_be_bytes(length);
                if length > MAX_V1_PAYLOAD as u64 {
                    return Err(Error::FrameTooLarge(length as usize));
                }
                let mut payload = vec![0; length as usize];
                self.stream.read_exact(&mut payload).await?;
                decode_json(
                    MessageType::from_v1(ty[0]).ok_or(Error::UnknownV1Type(ty[0]))?,
                    &payload,
                )
            }
            WireProtocol::V2 => {
                let mut header = [0; 8];
                self.stream.read_exact(&mut header).await?;
                let frame_type = u16::from_be_bytes([header[0], header[1]]);
                let flags = u16::from_be_bytes([header[2], header[3]]);
                if flags != 0 {
                    return Err(Error::UnsupportedFlags(flags));
                }
                let length =
                    u32::from_be_bytes(header[4..8].try_into().expect("header length")) as usize;
                if length > MAX_V2_PAYLOAD {
                    return Err(Error::FrameTooLarge(length));
                }
                let mut payload = vec![0; length];
                self.stream.read_exact(&mut payload).await?;
                if frame_type != 16 || payload.len() < 2 {
                    return Err(Error::MessageTypeMismatch);
                }
                let message_ty = u16::from_be_bytes([payload[0], payload[1]]);
                decode_json(
                    MessageType::from_v2(message_ty).ok_or(Error::UnknownV2Type(message_ty))?,
                    &payload[2..],
                )
            }
        }
    }
}

/// 已完成 v2 ClientHello/ServerHello 协商后的只写编码路径。
impl<S> FrpCodec<S>
where
    S: AsyncWrite + Unpin,
{
    pub async fn write_message_after_handshake(&mut self, message: &Message) -> Result<(), Error> {
        let (message_type, json) = encode_json(message)?;
        match self.protocol {
            WireProtocol::V1 => {
                if json.len() > MAX_V1_PAYLOAD {
                    return Err(Error::FrameTooLarge(json.len()));
                }
                self.stream.write_all(&[message_type.v1()]).await?;
                self.stream
                    .write_all(&(json.len() as u64).to_be_bytes())
                    .await?;
                self.stream.write_all(&json).await?;
                self.stream.flush().await?;
            }
            WireProtocol::V2 => {
                let mut payload = Vec::with_capacity(json.len() + 2);
                payload.extend_from_slice(&message_type.v2().to_be_bytes());
                payload.extend_from_slice(&json);
                if payload.len() > MAX_V2_PAYLOAD {
                    return Err(Error::FrameTooLarge(payload.len()));
                }
                self.stream.write_all(&16u16.to_be_bytes()).await?;
                self.stream.write_all(&0u16.to_be_bytes()).await?;
                self.stream
                    .write_all(&(payload.len() as u32).to_be_bytes())
                    .await?;
                self.stream.write_all(&payload).await?;
                self.stream.flush().await?;
            }
        }
        Ok(())
    }
}

fn encode_json(message: &Message) -> Result<(MessageType, Vec<u8>), Error> {
    Ok(match message {
        Message::Login(v) => (MessageType::Login, serde_json::to_vec(v)?),
        Message::LoginResp(v) => (MessageType::LoginResp, serde_json::to_vec(v)?),
        Message::NewProxy(v) => (MessageType::NewProxy, serde_json::to_vec(v)?),
        Message::NewProxyResp(v) => (MessageType::NewProxyResp, serde_json::to_vec(v)?),
        Message::CloseProxy(v) => (MessageType::CloseProxy, serde_json::to_vec(v)?),
        Message::NewWorkConn(v) => (MessageType::NewWorkConn, serde_json::to_vec(v)?),
        Message::ReqWorkConn(v) => (MessageType::ReqWorkConn, serde_json::to_vec(v)?),
        Message::StartWorkConn(v) => (MessageType::StartWorkConn, serde_json::to_vec(v)?),
        Message::Ping(v) => (MessageType::Ping, serde_json::to_vec(v)?),
        Message::Pong(v) => (MessageType::Pong, serde_json::to_vec(v)?),
    })
}

fn decode_json(ty: MessageType, payload: &[u8]) -> Result<Message, Error> {
    Ok(match ty {
        MessageType::Login => Message::Login(serde_json::from_slice(payload)?),
        MessageType::LoginResp => Message::LoginResp(serde_json::from_slice(payload)?),
        MessageType::NewProxy => Message::NewProxy(serde_json::from_slice(payload)?),
        MessageType::NewProxyResp => Message::NewProxyResp(serde_json::from_slice(payload)?),
        MessageType::CloseProxy => Message::CloseProxy(serde_json::from_slice(payload)?),
        MessageType::NewWorkConn => Message::NewWorkConn(serde_json::from_slice(payload)?),
        MessageType::ReqWorkConn => Message::ReqWorkConn(serde_json::from_slice(payload)?),
        MessageType::StartWorkConn => Message::StartWorkConn(serde_json::from_slice(payload)?),
        MessageType::Ping => Message::Ping(serde_json::from_slice(payload)?),
        MessageType::Pong => Message::Pong(serde_json::from_slice(payload)?),
    })
}

fn ensure_protocol(actual: WireProtocol, expected: WireProtocol) -> Result<(), Error> {
    if actual == expected {
        Ok(())
    } else {
        Err(Error::MessageTypeMismatch)
    }
}

pub fn auth_key(token: &str, timestamp: i64) -> String {
    let mut digest = Md5::new();
    digest.update(token.as_bytes());
    digest.update(timestamp.to_string().as_bytes());
    format!("{:x}", digest.finalize())
}

pub fn verify_auth_key(token: &str, timestamp: i64, supplied: &str) -> bool {
    auth_key(token, timestamp)
        .as_bytes()
        .ct_eq(supplied.as_bytes())
        .into()
}

impl fmt::Display for WireProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        })
    }
}

impl<S> FrpCodec<S> where S: AsyncRead + AsyncWrite + Unpin {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn v1_round_trip_uses_frp_json_frame() {
        let (a, b) = duplex(4096);
        let mut writer = FrpCodec::new(a, WireProtocol::V1);
        let mut reader = FrpCodec::new(b, WireProtocol::V1);
        let message = Message::Login(Login {
            version: "0.72.0".into(),
            ..Default::default()
        });
        writer.write_message(&message).await.expect("write");
        assert_eq!(reader.read_message().await.expect("read"), message);
    }

    #[tokio::test]
    async fn v2_round_trip_includes_magic_and_type() {
        let (a, b) = duplex(4096);
        let mut writer = FrpCodec::new(a, WireProtocol::V2);
        let mut reader = FrpCodec::new(b, WireProtocol::V2);
        let message = Message::Ping(Ping::default());
        writer.stream.write_all(V2_MAGIC).await.expect("magic");
        writer.write_message(&message).await.expect("write");
        assert_eq!(reader.read_message().await.expect("read"), message);
    }

    #[test]
    fn token_auth_matches_frp() {
        assert!(verify_auth_key("token", 1, &auth_key("token", 1)));
        assert!(!verify_auth_key("token", 1, "bad"));
    }
}
