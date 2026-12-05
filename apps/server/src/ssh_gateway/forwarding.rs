//! TCP 授权、反向监听与 SSH 通道生命周期

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
};

use anyhow::{Result, bail};
use russh::{
    ChannelId,
    keys::{Algorithm, PublicKey},
    server::{self, Auth, Handler, PublicKeyOffer, Session, VerifiedPublicKey},
};
use tokio::{
    net::TcpListener,
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

use super::{
    CLOSE_TIMEOUT, MAX_SESSION_FLOWS,
    config::requested_endpoint,
    policy::{Grant, Policy},
};

mod flow;
pub(super) use flow::PendingFlow;

struct Listener {
    request_address: Arc<str>,
    grant: Grant,
    task: JoinHandle<()>,
}

impl Listener {
    async fn stop(&mut self) -> Result<()> {
        self.task.abort();
        if timeout(CLOSE_TIMEOUT, &mut self.task).await.is_err() {
            bail!("关闭 SSH 反向监听超时");
        }
        Ok(())
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Authenticated {
    username: String,
    grant: Grant,
    _slot: OwnedSemaphorePermit,
}

/// 会话独有的认证身份、监听与转发通道编号
pub(super) struct SessionHandler {
    policy: Arc<Policy>,
    auth: Option<oneshot::Sender<Grant>>,
    owner: Option<Authenticated>,
    listeners: HashMap<SocketAddr, Listener>,
    channels: HashSet<ChannelId>,
    accepted: mpsc::Sender<PendingFlow>,
    flow_slots: Arc<Semaphore>,
    session_flows: Arc<Semaphore>,
    abort: Arc<Notify>,
    _session_slot: OwnedSemaphorePermit,
}

impl SessionHandler {
    /// 接管当前 SSH 会话的授权来源和通道监督资源
    pub(super) fn new(
        policy: Arc<Policy>,
        auth: oneshot::Sender<Grant>,
        accepted: mpsc::Sender<PendingFlow>,
        flow_slots: Arc<Semaphore>,
        abort: Arc<Notify>,
        session_slot: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            policy,
            auth: Some(auth),
            owner: None,
            listeners: HashMap::new(),
            channels: HashSet::new(),
            accepted,
            flow_slots,
            session_flows: Arc::new(Semaphore::new(MAX_SESSION_FLOWS)),
            abort,
            _session_slot: session_slot,
        }
    }
}

fn ed25519(algorithm: &Algorithm, key: &PublicKey) -> Option<[u8; 32]> {
    if *algorithm != Algorithm::Ed25519 {
        return None;
    }
    key.key_data().ed25519().map(|key| key.0)
}

impl Handler for SessionHandler {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth> {
        let allowed = ed25519(offer.algorithm, offer.public_key).is_some_and(|key| {
            self.policy
                .user(user)
                .and_then(|user| user.keys.get(&key).cloned())
                .is_some_and(|grant| !grant.is_revoked())
        });
        Ok(if allowed {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(&mut self, user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth> {
        let Some(key) = ed25519(key.algorithm, key.public_key) else {
            return Ok(Auth::reject());
        };
        let Some(owner) = self.policy.user(user) else {
            return Ok(Auth::reject());
        };
        let Some(grant) = owner.keys.get(&key) else {
            return Ok(Auth::reject());
        };
        if grant.is_revoked() {
            return Ok(Auth::reject());
        }
        let Ok(slot) = owner.sessions.clone().try_acquire_owned() else {
            return Ok(Auth::reject());
        };
        self.owner = Some(Authenticated {
            username: user.to_owned(),
            grant: grant.clone(),
            _slot: slot,
        });
        Ok(Auth::Accept)
    }

    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<()> {
        if let (Some(auth), Some(owner)) = (self.auth.take(), &self.owner) {
            let _ = auth.send(owner.grant.clone());
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool> {
        let Some(owner) = &self.owner else {
            return Ok(false);
        };
        let Some(endpoint) = requested_endpoint(address, *port) else {
            return Ok(false);
        };
        let Some(grant) = self
            .policy
            .user(&owner.username)
            .and_then(|user| user.endpoints.get(&endpoint).cloned())
        else {
            return Ok(false);
        };
        if owner.grant.is_revoked() || grant.is_revoked() {
            return Ok(false);
        }
        if let Some(listener) = self.listeners.get(&endpoint) {
            if !listener.grant.is_revoked() {
                return Ok(false);
            }
            if let Some(mut retired) = self.listeners.remove(&endpoint) {
                retired.stop().await?;
            }
        }
        self.listeners
            .retain(|_, listener| !listener.grant.is_revoked());

        let socket = match TcpListener::bind(endpoint).await {
            Ok(socket) => socket,
            Err(error) => {
                tracing::debug!(owner = %owner.username, %endpoint, %error, "SSH 反向监听绑定失败");
                return Ok(false);
            }
        };
        if owner.grant.is_revoked() || grant.is_revoked() {
            return Ok(false);
        }
        let request_address = Arc::<str>::from(address);
        let route = ForwardRoute {
            request_address: request_address.clone(),
            port: *port,
            listener_grant: grant.clone(),
            key_grant: owner.grant.clone(),
        };
        let task = tokio::spawn(accept_forwarded(
            socket,
            route,
            self.accepted.clone(),
            self.flow_slots.clone(),
            self.session_flows.clone(),
            self.abort.clone(),
        ));
        self.listeners.insert(
            endpoint,
            Listener {
                request_address,
                grant,
                task,
            },
        );
        tracing::info!(owner = %owner.username, %endpoint, "SSH 反向监听已启用");
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool> {
        let Some(endpoint) = requested_endpoint(address, port) else {
            return Ok(false);
        };
        let Some(listener) = self.listeners.get(&endpoint) else {
            return Ok(false);
        };
        if listener.request_address.as_ref() != address {
            return Ok(false);
        }
        if let Some(mut listener) = self.listeners.remove(&endpoint) {
            listener.stop().await?;
        }
        tracing::info!(%endpoint, "SSH 反向监听已取消");
        Ok(true)
    }

    async fn channel_open_confirmation(
        &mut self,
        id: ChannelId,
        _max_packet_size: u32,
        _window_size: u32,
        _session: &mut Session,
    ) -> Result<()> {
        // 对端迟迟未回收的通道也占用预算，避免长期会话累积协议状态
        if self.channels.len() >= MAX_SESSION_FLOWS * 2 || !self.channels.insert(id) {
            bail!("SSH 待关闭通道超过会话限额");
        }
        Ok(())
    }

    async fn channel_close(&mut self, id: ChannelId, _session: &mut server::Session) -> Result<()> {
        self.channels.remove(&id);
        Ok(())
    }
}

#[derive(Clone)]
struct ForwardRoute {
    request_address: Arc<str>,
    port: u32,
    listener_grant: Grant,
    key_grant: Grant,
}

impl ForwardRoute {
    fn is_revoked(&self) -> bool {
        self.listener_grant.is_revoked() || self.key_grant.is_revoked()
    }

    async fn revoked(&self) {
        tokio::select! {
            _ = self.listener_grant.revoked() => {}
            _ = self.key_grant.revoked() => {}
        }
    }
}

async fn accept_forwarded(
    listener: TcpListener,
    route: ForwardRoute,
    accepted: mpsc::Sender<PendingFlow>,
    flow_slots: Arc<Semaphore>,
    session_flows: Arc<Semaphore>,
    abort: Arc<Notify>,
) {
    let revoked = route.revoked();
    tokio::pin!(revoked);
    loop {
        let incoming = tokio::select! {
            biased;
            _ = &mut revoked => return,
            incoming = tunnel_transport::accept_tcp(&listener) => incoming,
        };
        let (stream, peer) = match incoming {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%error, "SSH 反向监听异常终止");
                abort.notify_one();
                return;
            }
        };
        let Ok(local_slot) = session_flows.clone().try_acquire_owned() else {
            continue;
        };
        let Ok(global_slot) = flow_slots.clone().try_acquire_owned() else {
            continue;
        };
        let flow = PendingFlow::new(stream, peer, route.clone(), local_slot, global_slot);
        if let Err(mpsc::error::TrySendError::Closed(_)) = accepted.try_send(flow) {
            return;
        }
    }
}
