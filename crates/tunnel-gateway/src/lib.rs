#![forbid(unsafe_code)]

//! WSS 入口按监听角色和请求路径授权。

use anyhow::Result;
use rustls::ServerConfig;
use std::sync::Arc;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
};
use tunnel_pki as pki;
use tunnel_protocol::{CONTROL, ENROLL, RELAY, control_auth};
use tunnel_session::State;
use tunnel_transport as wire;

mod connections;
mod control;
mod datagram_relay;
mod device_stream;
pub mod diagnostics;
mod http_stream;
mod native;
mod p2p;
mod private_access;
mod protocol_version;
mod public_ingress;
mod relay;
mod server_hooks;
mod stream_relay;
mod visitors;
mod work;
mod work_mux;

pub use datagram_relay::RelayListeners;
pub use native::{NativeConfig, NativeIngress, PortChange, PortError};
pub use p2p::P2pIngress;
pub use public_ingress::{HealthSnapshot, PublicEndpoints, PublicListeners};
use server_hooks::WorkTransport;
pub use server_hooks::{HookChain, HookRoute, ServerHooks};
pub use stream_relay::StreamRelayListeners;
pub use tunnel_transport::TransportTokenStatus;
use work::{WorkOrigin, bind, request_work, request_work_with_proxy};

#[derive(Clone, Copy, Debug)]
pub enum Role {
    Enroll,
    Control,
    Relay,
    Visit,
}

impl Role {
    fn allows(self, path: &str) -> bool {
        match self {
            Self::Enroll => path == ENROLL,
            Self::Control => path == CONTROL,
            Self::Relay => path == RELAY,
            Self::Visit => tunnel_protocol::validate_path(path).is_ok(),
        }
    }
}

#[derive(Clone)]
pub struct Tls {
    enrollment: Option<Arc<ServerConfig>>,
    authenticated: Arc<ServerConfig>,
    control: Arc<ServerConfig>,
    pub expires_at: i64,
}

impl Tls {
    pub fn new(
        root: &str,
        identity: &pki::Identity,
        enrollment_client_ca: Option<&str>,
    ) -> Result<Self> {
        let enrollment = enrollment_client_ca
            .map(|ca| {
                pki::ensure_separate_client_ca(root, &identity.chain, ca)?;
                pki::server_tls(ca, identity).map(Arc::new)
            })
            .transpose()?;
        let authenticated = pki::server_tls(root, identity)?;
        let mut control = authenticated.clone();
        control.alpn_protocols = vec![
            control_auth::POLICY_TLS_ALPN.to_vec(),
            control_auth::TLS_ALPN.to_vec(),
            b"http/1.1".to_vec(),
        ];
        Ok(Self {
            enrollment,
            authenticated: Arc::new(authenticated),
            control: Arc::new(control),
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
    let slots = Arc::new(Semaphore::new(1024));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            item = listener.accept() => {
                let (tcp, _) = item?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                let state = state.clone();
                let p2p = p2p.clone();
                let config = tls.borrow().clone();
                let token = token.clone();
                let hooks = hooks.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = connections::accept(tcp, state, config, role, &p2p, &token, &hooks).await {
                        tracing::debug!(%error, "网关连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "网关连接任务异常退出");
            },
        }
    }
}
