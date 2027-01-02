//! 描述活动链路的类型、元数据和管理查询契约

use serde::Serialize;
use std::net::SocketAddr;
use tunnel_transport::bandwidth::DeviceBandwidthLimits;
use uuid::Uuid;

use crate::RelayProtocol;

/// 网关或已授权设备实际承载的业务链路类型
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveLinkKind {
    NativeTcp,
    NativeUdp,
    PublicHttp,
    PublicHttps,
    PublicTls,
    PublicWs,
    PublicWss,
    Stcp,
    Sudp,
    XtcpRelay,
    XtcpDirect,
    TcpMux,
    Ssh,
}

/// Endpoint 入口到客户端的实际传输路径。
///
/// 该字段只在数据面完成路径协商后写入。未写入时表示服务端尚未收到
/// 可信的路径回执，管理台必须显示“未上报”，不能根据入口编号猜测路径。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointRouteMode {
    EndpointDirect,
    ServerRelay,
}

/// 建立连接后由已授权的业务入口登记的元数据
#[derive(Clone)]
pub struct ActiveLinkMetadata {
    pub owner: String,
    pub path: String,
    pub kind: ActiveLinkKind,
    pub transport: Option<RelayProtocol>,
    pub peer: Option<SocketAddr>,
    pub provider: Option<String>,
    pub visitor: Option<String>,
    /// 目标地址或目标客户端标识，无法从入口确定时为空。
    pub target: Option<String>,
    /// 当前准入决策命中的安全组规则索引。
    pub security_rule: Option<String>,
    pub can_limit: bool,
    pub public_route: bool,
    /// 承担公网入口的 Endpoint 编号。服务器入口或旧记录为空。
    pub endpoint_id: Option<String>,
    /// Endpoint 上实际承载的监听地址或路径。
    pub endpoint_path: Option<String>,
}

/// 一次观测的连接信息，速率为手动叠加的单链路额度
#[derive(Serialize)]
pub struct ActiveLinkSnapshot {
    pub id: Uuid,
    pub path: String,
    pub kind: ActiveLinkKind,
    pub transport: Option<RelayProtocol>,
    pub peer: Option<SocketAddr>,
    pub provider: Option<String>,
    pub visitor: Option<String>,
    pub started_at_ms: i64,
    pub last_activity_at_ms: i64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub bandwidth: DeviceBandwidthLimits,
    pub can_limit: bool,
    pub public_route: bool,
    /// 承担公网入口的 Endpoint 编号，服务器入口为空。
    pub endpoint_id: Option<String>,
    /// Endpoint 上实际承载的监听地址或路径。
    pub endpoint_path: Option<String>,
    /// Endpoint 到客户端的实际路径，尚未完成协商时为空。
    pub route_mode: Option<EndpointRouteMode>,
    pub closing: bool,
}

/// 先按账号隔离，再按页面选定的映射路径、类型和搜索词过滤
pub struct ActiveLinkFilter<'a> {
    pub path: Option<&'a str>,
    /// 只查看承担指定公网入口的 Endpoint 会话。
    pub endpoint_id: Option<&'a str>,
    /// 只查看数据面确认的 Endpoint 直连或中继会话。
    pub route_mode: Option<EndpointRouteMode>,
    pub client: Option<&'a str>,
    pub provider: Option<&'a str>,
    pub visitor: Option<&'a str>,
    pub kind: Option<ActiveLinkKind>,
    pub keyword: &'a str,
    pub include_public: bool,
    pub include_mappings: bool,
}

impl Default for ActiveLinkFilter<'_> {
    fn default() -> Self {
        Self {
            path: None,
            endpoint_id: None,
            route_mode: None,
            client: None,
            provider: None,
            visitor: None,
            kind: None,
            keyword: "",
            include_public: true,
            include_mappings: true,
        }
    }
}

pub struct ActiveLinkPage {
    pub items: Vec<ActiveLinkSnapshot>,
    pub total: usize,
}

pub enum ActiveLinkUpdate {
    Updated(ActiveLinkSnapshot),
    Missing,
    Closing,
    Unsupported,
}
