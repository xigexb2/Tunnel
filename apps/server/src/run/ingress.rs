//! 启动独立的访问、设备控制、中继和注册连接入口

use anyhow::Result;
use std::sync::Arc;
use tokio::{net::TcpListener, sync::watch};
use tunnel_gateway as gateway;
use tunnel_session as state;
use tunnel_transport::TransportTokenGate;

pub(super) struct IngressListeners {
    pub(super) visitor: TcpListener,
    pub(super) control: TcpListener,
    pub(super) relay: TcpListener,
    pub(super) enrollment: Option<TcpListener>,
}

impl IngressListeners {
    pub(super) async fn run(
        self,
        state: Arc<state::State>,
        tls: watch::Receiver<gateway::Tls>,
        p2p: Arc<gateway::P2pIngress>,
        token: TransportTokenGate,
        hooks: gateway::ServerHooks,
    ) -> Result<()> {
        use gateway::Role;
        let registration = async {
            match self.enrollment {
                Some(listener) => {
                    gateway::run(
                        listener,
                        state.clone(),
                        tls.clone(),
                        Role::Enroll,
                        token.clone(),
                    )
                    .await
                }
                None => std::future::pending().await,
            }
        };
        tokio::try_join!(
            registration,
            gateway::run_with_hooks(
                self.control,
                state.clone(),
                tls.clone(),
                Role::Control,
                p2p.clone(),
                token.clone(),
                hooks.clone(),
            ),
            gateway::run_with_hooks(
                self.relay,
                state.clone(),
                tls.clone(),
                Role::Relay,
                p2p.clone(),
                token.clone(),
                hooks,
            ),
            gateway::run_with_p2p(
                self.visitor,
                state.clone(),
                tls.clone(),
                Role::Visit,
                p2p,
                token.clone()
            ),
        )
        .map(|_| ())
    }
}
