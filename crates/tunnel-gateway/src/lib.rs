#![forbid(unsafe_code)]

//! WSS 入口按监听角色和请求路径授权。

use anyhow::Result;
use rustls::ServerConfig;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::JoinSet,
};
use tunnel_pki as pki;
use tunnel_protocol::{CONTROL, RELAY, control_auth};
use tunnel_session::State;
use tunnel_storage::SecurityProtocol;
use tunnel_transport as wire;

mod admission;
mod connections;
mod control;
mod device_key;
mod device_stream;
pub mod diagnostics;
mod direct;
mod http_stream;
mod mqtt;
mod native;
pub mod neutrino;
mod p2p;
mod private_access;
mod protocol_version;
mod proxy_ingress;
mod public_ingress;
mod relay;
mod server_hooks;
mod stream_relay;
mod visitors;
mod work;
mod work_mux;

pub use connections::{QuicVisitor, RelayListeners, WebHost};
pub use device_key::DeviceEnrollment;
pub use mqtt::{
    MqttBrokerConfig, MqttBrokerSecurity, MqttClientTlsIdentity, MqttPeer, MqttPeerTopics, run_mqtt,
};
pub use native::{
    CompatPort, CompatPortError, CompatPortPolicy, NativeConfig, NativeIngress, NativeMetrics,
    PortChange, PortError,
};
pub use p2p::P2pIngress;
pub use proxy_ingress::TrustedProxyPeers;
pub use public_ingress::{
    AdminHttp3, HealthSnapshot, Http3RequestBody, PublicEndpoints, PublicListenerReservation,
    PublicListeners, acme_http, business_key_algorithm, validate_acme_certificate,
    validate_active_domain_certificate, validate_uploaded_certificate,
};
use server_hooks::WorkTransport;
pub use server_hooks::{CloseMapping, HookChain, HookRoute, ServerHooks};
pub use stream_relay::StreamRelayListeners;
pub use tunnel_transport::{ListenerProbe, TransportTokenStatus};

/// 在系统入口接收连接前执行全局安全组判定。
///
/// 没有启用全局安全组时保持原有开放行为。策略按 `global_order` 由存储层组合，
/// 调用方只需要提供来源地址、协议和监听端口即可复用同一判定逻辑。
pub async fn global_security_allows(
    state: &State,
    source: SocketAddr,
    protocol: SecurityProtocol,
    local_port: u16,
) -> Result<bool> {
    let policy = state.db.global_access_set().await?;
    let decision = policy
        .as_ref()
        .map(|policy| policy.inspect_for(source.ip(), Some(protocol), Some(local_port)));
    Ok(private_access::security::record(
        decision.as_ref(),
        source,
        protocol,
        local_port,
        "系统入口",
        "未认证",
    )
    .0)
}
use work::{WorkOrigin, bind, request_work_with_proxy};

/// 限定监听器可接受的控制、工作和访问协议
#[derive(Clone, Debug)]
pub enum Role {
    Control,
    Relay,
    Visit,
    SharedWeb(WebHost),
}

impl Role {
    fn allows(&self, path: &str) -> bool {
        match self {
            Self::Control => path == CONTROL,
            Self::Relay => path == RELAY,
            Self::Visit => tunnel_protocol::validate_path(path).is_ok(),
            Self::SharedWeb(_) => matches!(path, CONTROL | RELAY) || Self::Visit.allows(path),
        }
    }
}

/// 同一证书代次按入口角色派生的双向 TLS 配置
#[derive(Clone)]
pub struct Tls {
    authenticated: Arc<ServerConfig>,
    control: Arc<ServerConfig>,
    relay: Arc<ServerConfig>,
    visitor: Arc<ServerConfig>,
    shared_web: Arc<ServerConfig>,
    mqtt: Arc<ServerConfig>,
    /// 当前服务端证书的到期时间，单位为 Unix 秒
    pub expires_at: i64,
}

impl Tls {
    /// 使用服务端身份和信任锚构造各入口配置，发布者可一次性替换完整代次
    pub fn new(root: &str, identity: &pki::Identity) -> Result<Self> {
        let authenticated = pki::server_tls(root, identity)?;
        let mut control = authenticated.clone();
        control.alpn_protocols = vec![
            control_auth::DDNS_PROXY_V1_TLS_ALPN.to_vec(),
            control_auth::DDNS_TLS_ALPN.to_vec(),
            control_auth::PROXY_V1_TLS_ALPN.to_vec(),
            control_auth::RESOURCES_TLS_ALPN.to_vec(),
            control_auth::EXTENSIONS_TLS_ALPN.to_vec(),
            control_auth::LIVENESS_TLS_ALPN.to_vec(),
            control_auth::P2P_LINK_TLS_ALPN.to_vec(),
            control_auth::XTCP_RETRY_TLS_ALPN.to_vec(),
            control_auth::MAPPING_ASSIGNMENT_TLS_ALPN.to_vec(),
            control_auth::DEVICE_LOG_TLS_ALPN.to_vec(),
            control_auth::MANAGED_P2P_TLS_ALPN.to_vec(),
            control_auth::REVISION_TLS_ALPN.to_vec(),
            control_auth::POLICY_TLS_ALPN.to_vec(),
            control_auth::TLS_ALPN.to_vec(),
            b"http/1.1".to_vec(),
        ];
        let mut relay = authenticated.clone();
        relay.alpn_protocols = vec![
            tunnel_protocol::relay_auth::TLS_ALPN.to_vec(),
            b"http/1.1".to_vec(),
        ];
        let mut visitor = authenticated.clone();
        visitor.alpn_protocols = vec![
            tunnel_protocol::visitor_auth::TLS_ALPN.to_vec(),
            wire::http_stream::ALPN.to_vec(),
            wire::http_stream::H1_ALPN.to_vec(),
            b"http/1.1".to_vec(),
        ];
        let mut shared_web = authenticated.clone();
        shared_web.alpn_protocols = vec![
            wire::http_stream::ALPN.to_vec(),
            control_auth::DDNS_PROXY_V1_TLS_ALPN.to_vec(),
            control_auth::DDNS_TLS_ALPN.to_vec(),
            control_auth::PROXY_V1_TLS_ALPN.to_vec(),
            control_auth::RESOURCES_TLS_ALPN.to_vec(),
            control_auth::EXTENSIONS_TLS_ALPN.to_vec(),
            control_auth::LIVENESS_TLS_ALPN.to_vec(),
            control_auth::P2P_LINK_TLS_ALPN.to_vec(),
            control_auth::XTCP_RETRY_TLS_ALPN.to_vec(),
            control_auth::MAPPING_ASSIGNMENT_TLS_ALPN.to_vec(),
            control_auth::DEVICE_LOG_TLS_ALPN.to_vec(),
            wire::http_stream::H1_ALPN.to_vec(),
            control_auth::MANAGED_P2P_TLS_ALPN.to_vec(),
            control_auth::REVISION_TLS_ALPN.to_vec(),
            control_auth::POLICY_TLS_ALPN.to_vec(),
            control_auth::TLS_ALPN.to_vec(),
            tunnel_protocol::relay_auth::TLS_ALPN.to_vec(),
            b"http/1.1".to_vec(),
        ];
        // Broker 的安全模式只作用于外层连接，隧道内层始终沿用双向 PQC 认证。
        let mut mqtt = authenticated.clone();
        mqtt.alpn_protocols = vec![
            control_auth::DDNS_PROXY_V1_TLS_ALPN.to_vec(),
            control_auth::DDNS_TLS_ALPN.to_vec(),
            control_auth::PROXY_V1_TLS_ALPN.to_vec(),
            control_auth::RESOURCES_TLS_ALPN.to_vec(),
            control_auth::EXTENSIONS_TLS_ALPN.to_vec(),
        ];
        Ok(Self {
            authenticated: Arc::new(authenticated),
            control: Arc::new(control),
            relay: Arc::new(relay),
            visitor: Arc::new(visitor),
            shared_web: Arc::new(shared_web),
            mqtt: Arc::new(mqtt),
            expires_at: identity.expires_at,
        })
    }
}

/// 运行独立 TCP 入口，使用默认钩子且关闭 XTCP 探测
pub async fn run(
    listener: TcpListener,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    role: Role,
    token: wire::TransportTokenGate,
) -> Result<()> {
    let (p2p, _) = P2pIngress::bind(None, None).await?;
    run_with_p2p(listener, state, tls, role, p2p, token).await
}

/// 使用调用方提供的 XTCP 探测状态运行 TCP 入口
pub async fn run_with_p2p(
    listener: TcpListener,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    role: Role,
    p2p: Arc<P2pIngress>,
    token: wire::TransportTokenGate,
) -> Result<()> {
    run_with_hooks(
        listener,
        state,
        tls,
        role,
        p2p,
        token,
        ServerHooks::default(),
    )
    .await
}

/// 原生网关可从独占监听或已完成协议分流的队列接受连接。
pub enum TcpIncoming {
    Listener(TcpListener),
    Classified(mpsc::Receiver<TcpStream>),
}

impl From<TcpListener> for TcpIncoming {
    fn from(listener: TcpListener) -> Self {
        Self::Listener(listener)
    }
}

impl TcpIncoming {
    async fn next(&mut self) -> Result<TcpStream> {
        match self {
            Self::Listener(listener) => Ok(wire::accept_tcp(listener).await?.0),
            Self::Classified(queue) => queue
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("共享入口队列已关闭")),
        }
    }
}

/// 运行受角色和准入钩子约束的 TCP 入口
///
/// 每条连接读取证书快照。取消入口任务会同时取消其仍在运行的连接任务
pub async fn run_with_hooks(
    listener: impl Into<TcpIncoming>,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    role: Role,
    p2p: Arc<P2pIngress>,
    token: wire::TransportTokenGate,
    hooks: ServerHooks,
) -> Result<()> {
    let mut listener = listener.into();
    let slots = connections::ConnectionLimits::new(&role);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            item = listener.next() => {
                let tcp = item?;
                let source = tcp.peer_addr()?;
                let local_port = tcp.local_addr()?.port();
                if !global_security_allows(&state, source, SecurityProtocol::Tcp, local_port).await? {
                    tracing::debug!(source = %source, local_port, "全局安全组拒绝系统 TCP 入口连接");
                    continue;
                }
                let Some(permit) = slots.acquire() else { continue; };
                let state = state.clone();
                let p2p = p2p.clone();
                let config = tls.borrow().clone();
                let role = role.clone();
                let token = token.clone();
                let hooks = hooks.clone();
                tasks.spawn(async move {
                    if let Err(error) = connections::accept(tcp, state, config, role, &p2p, (&token, &hooks), permit).await {
                        tracing::debug!(%error, "网关连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(runtime_event = "gateway.runtime_failed", %error, "网关连接任务异常退出");
            },
        }
    }
}
