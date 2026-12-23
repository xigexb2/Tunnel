//! 客户端部署文件使用的公网域名和外部端口。
//!
//! author: xigexb
//! data: 2026-12-12T13:37:15+08:00
//! since: 0.0.2

/// 记录运营者公布的接入地址，允许外部映射端口与服务端监听不同。
#[derive(Clone)]
pub struct ClientPublicEndpoints {
    /// 客户端校验网关证书时使用的 DNS 名称或 IP。
    pub host: String,
    /// 原生控制、FRP 和中微子可共享的 TCP 端口。
    pub control: u16,
    /// 原生客户端通过 HTTP/3 领证的 UDP 端口。
    pub web: u16,
    /// TLS 和 QUIC 工作中继共用的公网端口。
    pub relay: u16,
    /// QUIC 的公网转发端口，未指定时使用所选协议实际启用的监听端口。
    pub quic: Option<u16>,
    /// KCP 工作连接的外部 UDP 端口。
    pub kcp: u16,
}
