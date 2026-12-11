//! FRP v0.72.0 兼容消息和 JSON 消息类型编号

use serde::{Deserialize, Serialize};

use crate::{Error, NatHoleClient, NatHoleReport, NatHoleResp, NatHoleSid, NatHoleVisitor};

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

/// 私有代理来访连接的凭据和数据流选项
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NewVisitorConn {
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub sign_key: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub use_encryption: bool,
    #[serde(default)]
    pub use_compression: bool,
}

/// 私有代理来访接入结果，成功后接续业务流
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NewVisitorConnResp {
    #[serde(default)]
    pub proxy_name: String,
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

#[allow(clippy::large_enum_variant)]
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
    NewVisitorConn(NewVisitorConn),
    NewVisitorConnResp(NewVisitorConnResp),
    Ping(Ping),
    Pong(Pong),
    NatHoleVisitor(NatHoleVisitor),
    NatHoleClient(NatHoleClient),
    NatHoleResp(NatHoleResp),
    NatHoleSid(NatHoleSid),
    NatHoleReport(NatHoleReport),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MessageType {
    Login,
    LoginResp,
    NewProxy,
    NewProxyResp,
    CloseProxy,
    NewWorkConn,
    ReqWorkConn,
    StartWorkConn,
    NewVisitorConn,
    NewVisitorConnResp,
    Ping,
    Pong,
    NatHoleVisitor,
    NatHoleClient,
    NatHoleResp,
    NatHoleSid,
    NatHoleReport,
}

impl MessageType {
    pub(crate) fn v1(self) -> u8 {
        match self {
            Self::Login => b'o',
            Self::LoginResp => b'1',
            Self::NewProxy => b'p',
            Self::NewProxyResp => b'2',
            Self::CloseProxy => b'c',
            Self::NewWorkConn => b'w',
            Self::ReqWorkConn => b'r',
            Self::StartWorkConn => b's',
            Self::NewVisitorConn => b'v',
            Self::NewVisitorConnResp => b'3',
            Self::Ping => b'h',
            Self::Pong => b'4',
            Self::NatHoleVisitor => b'i',
            Self::NatHoleClient => b'n',
            Self::NatHoleResp => b'm',
            Self::NatHoleSid => b'5',
            Self::NatHoleReport => b'6',
        }
    }

    pub(crate) fn v2(self) -> u16 {
        match self {
            Self::Login => 1,
            Self::LoginResp => 2,
            Self::NewProxy => 3,
            Self::NewProxyResp => 4,
            Self::CloseProxy => 5,
            Self::NewWorkConn => 6,
            Self::ReqWorkConn => 7,
            Self::StartWorkConn => 8,
            Self::NewVisitorConn => 9,
            Self::NewVisitorConnResp => 10,
            Self::Ping => 11,
            Self::Pong => 12,
            Self::NatHoleVisitor => 14,
            Self::NatHoleClient => 15,
            Self::NatHoleResp => 16,
            Self::NatHoleSid => 17,
            Self::NatHoleReport => 18,
        }
    }

    pub(crate) fn from_v1(value: u8) -> Option<Self> {
        Some(match value {
            b'o' => Self::Login,
            b'1' => Self::LoginResp,
            b'p' => Self::NewProxy,
            b'2' => Self::NewProxyResp,
            b'c' => Self::CloseProxy,
            b'w' => Self::NewWorkConn,
            b'r' => Self::ReqWorkConn,
            b's' => Self::StartWorkConn,
            b'v' => Self::NewVisitorConn,
            b'3' => Self::NewVisitorConnResp,
            b'h' => Self::Ping,
            b'4' => Self::Pong,
            b'i' => Self::NatHoleVisitor,
            b'n' => Self::NatHoleClient,
            b'm' => Self::NatHoleResp,
            b'5' => Self::NatHoleSid,
            b'6' => Self::NatHoleReport,
            _ => return None,
        })
    }

    pub(crate) fn from_v2(value: u16) -> Option<Self> {
        Some(match value {
            1 => Self::Login,
            2 => Self::LoginResp,
            3 => Self::NewProxy,
            4 => Self::NewProxyResp,
            5 => Self::CloseProxy,
            6 => Self::NewWorkConn,
            7 => Self::ReqWorkConn,
            8 => Self::StartWorkConn,
            9 => Self::NewVisitorConn,
            10 => Self::NewVisitorConnResp,
            11 => Self::Ping,
            12 => Self::Pong,
            14 => Self::NatHoleVisitor,
            15 => Self::NatHoleClient,
            16 => Self::NatHoleResp,
            17 => Self::NatHoleSid,
            18 => Self::NatHoleReport,
            _ => return None,
        })
    }
}

pub(crate) fn encode_json(message: &Message) -> Result<(MessageType, Vec<u8>), Error> {
    Ok(match message {
        Message::Login(v) => (MessageType::Login, serde_json::to_vec(v)?),
        Message::LoginResp(v) => (MessageType::LoginResp, serde_json::to_vec(v)?),
        Message::NewProxy(v) => (MessageType::NewProxy, serde_json::to_vec(v)?),
        Message::NewProxyResp(v) => (MessageType::NewProxyResp, serde_json::to_vec(v)?),
        Message::CloseProxy(v) => (MessageType::CloseProxy, serde_json::to_vec(v)?),
        Message::NewWorkConn(v) => (MessageType::NewWorkConn, serde_json::to_vec(v)?),
        Message::ReqWorkConn(v) => (MessageType::ReqWorkConn, serde_json::to_vec(v)?),
        Message::StartWorkConn(v) => (MessageType::StartWorkConn, serde_json::to_vec(v)?),
        Message::NewVisitorConn(v) => (MessageType::NewVisitorConn, serde_json::to_vec(v)?),
        Message::NewVisitorConnResp(v) => (MessageType::NewVisitorConnResp, serde_json::to_vec(v)?),
        Message::Ping(v) => (MessageType::Ping, serde_json::to_vec(v)?),
        Message::Pong(v) => (MessageType::Pong, serde_json::to_vec(v)?),
        Message::NatHoleVisitor(v) => (MessageType::NatHoleVisitor, serde_json::to_vec(v)?),
        Message::NatHoleClient(v) => (MessageType::NatHoleClient, serde_json::to_vec(v)?),
        Message::NatHoleResp(v) => (MessageType::NatHoleResp, serde_json::to_vec(v)?),
        Message::NatHoleSid(v) => (MessageType::NatHoleSid, serde_json::to_vec(v)?),
        Message::NatHoleReport(v) => (MessageType::NatHoleReport, serde_json::to_vec(v)?),
    })
}

pub(crate) fn decode_json(ty: MessageType, payload: &[u8]) -> Result<Message, Error> {
    Ok(match ty {
        MessageType::Login => Message::Login(serde_json::from_slice(payload)?),
        MessageType::LoginResp => Message::LoginResp(serde_json::from_slice(payload)?),
        MessageType::NewProxy => Message::NewProxy(serde_json::from_slice(payload)?),
        MessageType::NewProxyResp => Message::NewProxyResp(serde_json::from_slice(payload)?),
        MessageType::CloseProxy => Message::CloseProxy(serde_json::from_slice(payload)?),
        MessageType::NewWorkConn => Message::NewWorkConn(serde_json::from_slice(payload)?),
        MessageType::ReqWorkConn => Message::ReqWorkConn(serde_json::from_slice(payload)?),
        MessageType::StartWorkConn => Message::StartWorkConn(serde_json::from_slice(payload)?),
        MessageType::NewVisitorConn => Message::NewVisitorConn(serde_json::from_slice(payload)?),
        MessageType::NewVisitorConnResp => {
            Message::NewVisitorConnResp(serde_json::from_slice(payload)?)
        }
        MessageType::Ping => Message::Ping(serde_json::from_slice(payload)?),
        MessageType::Pong => Message::Pong(serde_json::from_slice(payload)?),
        MessageType::NatHoleVisitor => Message::NatHoleVisitor(serde_json::from_slice(payload)?),
        MessageType::NatHoleClient => Message::NatHoleClient(serde_json::from_slice(payload)?),
        MessageType::NatHoleResp => Message::NatHoleResp(serde_json::from_slice(payload)?),
        MessageType::NatHoleSid => Message::NatHoleSid(serde_json::from_slice(payload)?),
        MessageType::NatHoleReport => Message::NatHoleReport(serde_json::from_slice(payload)?),
    })
}
