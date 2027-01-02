//! 结构化协议消息的固定命令字。既有编号在同一代次内保持稳定。

use crate::{Request, Response, control_auth, relay_auth, visitor_auth};
use serde::{Serialize, de::DeserializeOwned};

/// 可由信令帧承载的消息，接收端应核对命令字和解出的消息类型
pub trait WireMessage: Serialize + DeserializeOwned {
    /// 返回消息在当前协议代次内固定的线上编号
    fn command(&self) -> u8;
}

macro_rules! handshake_command {
    ($message:ty, $code:literal) => {
        impl WireMessage for $message {
            fn command(&self) -> u8 {
                $code
            }
        }
    };
}

handshake_command!(control_auth::Hello, 0x01);
handshake_command!(control_auth::Ready, 0x02);
handshake_command!(relay_auth::Hello, 0x03);
handshake_command!(relay_auth::Ready, 0x04);
handshake_command!(visitor_auth::Hello, 0x05);
handshake_command!(visitor_auth::Ready, 0x06);

impl WireMessage for Request {
    fn command(&self) -> u8 {
        match self {
            Self::ControlHeartbeat => 0x10,
            Self::ConfigSnapshot { .. } => 0x11,
            Self::Renew { .. } => 0x12,
            Self::RenewIdentity { .. } => 0x13,
            Self::ControlManaged => 0x14,
            Self::DeviceLogs { .. } => 0x15,
            Self::DeviceRuntimeApplied { .. } => 0x16,
            Self::VisitorConfigApplied { .. } => 0x17,
            Self::VisitManaged { .. } => 0x18,
            Self::P2pVisitManaged { .. } => 0x19,
            Self::Bind { .. } => 0x1a,
            Self::BindVersioned { .. } => 0x1b,
            Self::P2pProvider { .. } => 0x1c,
            Self::P2pCertificateRequest { .. } => 0x1d,
            Self::P2pCandidates { .. } => 0x1e,
            Self::P2pReady => 0x1f,
            Self::P2pDirectSelected => 0x20,
            Self::P2pTraffic { .. } => 0x21,
            Self::P2pTrafficReplay { .. } => 0x22,
            Self::P2pProviderReplay { .. } => 0x23,
            Self::VisitorListenerReserved { .. } => 0x24,
            Self::VisitManagedSource { .. } => 0x25,
            Self::P2pLinkBandwidthApplied { .. } => 0x26,
            Self::DeviceResources { .. } => 0x27,
            Self::DdnsObservation { .. } => 0x28,
            Self::DdnsClientUpdateResult { .. } => 0x29,
            Self::EndpointIngressApplied { .. } => 0x2a,
            Self::EndpointPortStatus { .. } => 0x2b,
            Self::P2pVisitEndpointUdp { .. } => 0x2c,
        }
    }
}

impl WireMessage for Response {
    fn command(&self) -> u8 {
        match self {
            Self::DeviceLogPoll => 0x40,
            Self::DeviceLogAck { .. } => 0x41,
            Self::DeviceRuntimeConfig { .. } => 0x42,
            Self::VisitorConfig { .. } => 0x43,
            Self::ConfigSnapshot { .. } => 0x44,
            Self::Certificate { .. } => 0x45,
            Self::Ready => 0x46,
            Self::ReadyDatagrams => 0x47,
            Self::Heartbeat { .. } => 0x48,
            Self::RotateIdentity { .. } => 0x49,
            Self::Open { .. } => 0x4a,
            Self::OpenProxyTcp { .. } => 0x4b,
            Self::OpenProxyUdp { .. } => 0x4c,
            Self::OpenDatagrams { .. } => 0x4d,
            Self::OpenRelay { .. } => 0x4e,
            Self::OpenVersioned { .. } => 0x4f,
            Self::ChannelBound { .. } => 0x50,
            Self::OpenP2p { .. } => 0x51,
            Self::P2pProbe { .. } => 0x52,
            Self::P2pProbeCandidates { .. } => 0x53,
            Self::P2pRequestCertificate => 0x54,
            Self::P2pManagedPeer { .. } => 0x55,
            Self::P2pCommitted { .. } => 0x56,
            Self::P2pProviderAudit { .. } => 0x57,
            Self::P2pProviderAuditWithReport { .. } => 0x58,
            Self::P2pSelectDirect { .. } => 0x59,
            Self::P2pSelectDirectWithReport { .. } => 0x5a,
            Self::P2pReportGrant { .. } => 0x5b,
            Self::P2pSignedLease { .. } => 0x5d,
            Self::P2pTrafficRecorded => 0x5e,
            Self::P2pTrafficReplayExpired => 0x5f,
            Self::Error { .. } => 0x60,
            Self::ReserveVisitorListener { .. } => 0x61,
            Self::P2pLinkBandwidth { .. } => 0x62,
            Self::EndpointIngressConfig { .. } => 0x63,
            Self::EndpointIngressPart { .. } => 0x64,
            Self::OpenP2pUdp { .. } => 0x65,
        }
    }
}
