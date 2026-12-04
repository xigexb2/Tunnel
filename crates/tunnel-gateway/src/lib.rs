#![forbid(unsafe_code)]

//! WSS 入口按监听角色和请求路径授权。

use anyhow::Result;
use rustls::ServerConfig;
use std::{io, net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
};
use tunnel_pki as pki;
use tunnel_protocol::{CONTROL, RELAY, control_auth};
use tunnel_session::State;
use tunnel_transport as wire;

mod connections;
mod control;
mod datagram_relay;
mod device_key;
mod device_stream;
pub mod diagnostics;
mod http_stream;
mod mqtt;
mod native;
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

pub use connections::{QuicVisitor, WebHost};
pub use datagram_relay::RelayListeners;
pub use device_key::DeviceEnrollment;
pub use mqtt::{MqttBrokerConfig, MqttClientTlsIdentity, MqttPeer, MqttPeerTopics, run_mqtt};
pub use native::{NativeConfig, NativeIngress, NativeMetrics, PortChange, PortError};
pub use p2p::P2pIngress;
pub use proxy_ingress::TrustedProxyPeers;
pub use public_ingress::{
    AdminHttp3, HealthSnapshot, Http3RequestBody, PublicEndpoints, PublicListenerConfig,
    PublicListenerReservation, PublicListeners, validate_uploaded_certificate,
};
use server_hooks::WorkTransport;
pub use server_hooks::{CloseMapping, HookChain, HookRoute, ServerHooks};
pub use stream_relay::StreamRelayListeners;
pub use tunnel_transport::{ListenerProbe, TransportTokenStatus};
use work::{WorkOrigin, bind, request_work_with_proxy};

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

#[derive(Clone)]
pub struct Tls {
    authenticated: Arc<ServerConfig>,
    control: Arc<ServerConfig>,
    relay: Arc<ServerConfig>,
    visitor: Arc<ServerConfig>,
    shared_web: Arc<ServerConfig>,
    mqtt: Arc<ServerConfig>,
    pub expires_at: i64,
}

impl Tls {
    pub fn new(root: &str, identity: &pki::Identity) -> Result<Self> {
        let authenticated = pki::server_tls(root, identity)?;
        let mut control = authenticated.clone();
        control.alpn_protocols = vec![
            control_auth::EXTENSIONS_TLS_ALPN.to_vec(),
            control_auth::LIVENESS_TLS_ALPN.to_vec(),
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
            control_auth::EXTENSIONS_TLS_ALPN.to_vec(),
            control_auth::LIVENESS_TLS_ALPN.to_vec(),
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
        let mut mqtt = authenticated.clone();
        mqtt.alpn_protocols = vec![control_auth::EXTENSIONS_TLS_ALPN.to_vec()];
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

/// 启动独立入口并为控制会话应用服务端准入钩子
pub async fn run_with_hooks(
    listener: TcpListener,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    role: Role,
    p2p: Arc<P2pIngress>,
    token: wire::TransportTokenGate,
    hooks: ServerHooks,
) -> Result<()> {
    let slots = connections::ConnectionLimits::new(&role);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            item = accept_tcp(&listener) => {
                let (tcp, _) = item?;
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

async fn accept_tcp(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        let accepted = listener.accept().await;
        match &accepted {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::Interrupted
                ) =>
            {
                // 单个连接在接收之前中止，不应终止监听；连续错误时主动让出调度预算。
                tokio::task::consume_budget().await;
            }
            _ => return accepted,
        }
    }
}
