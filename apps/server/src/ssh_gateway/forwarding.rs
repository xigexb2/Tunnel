//! TCP 授权、反向监听与 SSH 通道生命周期

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
};

use anyhow::{Result, bail};
use russh::{
    ChannelId,
    keys::Algorithm,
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
    config::{User, Users, requested_endpoint},
};

mod flow;
pub(super) use flow::PendingFlow;

struct Listener {
    request_address: Arc<str>,
    task: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 会话独有的认证身份、监听与转发通道编号
pub(super) struct SessionHandler {
    users: Arc<Users>,
    auth: Option<oneshot::Sender<()>>,
    owner: Option<(Arc<User>, OwnedSemaphorePermit)>,
    listeners: HashMap<SocketAddr, Listener>,
    channels: HashSet<ChannelId>,
    accepted: mpsc::Sender<PendingFlow>,
    flow_slots: Arc<Semaphore>,
    session_flows: Arc<Semaphore>,
    abort: Arc<Notify>,
    _session_slot: OwnedSemaphorePermit,
}

impl SessionHandler {
    pub(super) fn new(
        users: Arc<Users>,
        auth: oneshot::Sender<()>,
        accepted: mpsc::Sender<PendingFlow>,
        flow_slots: Arc<Semaphore>,
        abort: Arc<Notify>,
        session_slot: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            users,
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

impl Handler for SessionHandler {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth> {
        let allowed = *offer.algorithm == Algorithm::Ed25519
            && self
                .users
                .get(user)
                .is_some_and(|user| user.allows(offer.public_key));
        Ok(if allowed {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(&mut self, user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth> {
        let Some(owner) = self.users.get(user) else {
            return Ok(Auth::reject());
        };
        if *key.algorithm != Algorithm::Ed25519 || !owner.allows(key.public_key) {
            return Ok(Auth::reject());
        }
        let Ok(slot) = owner.sessions.clone().try_acquire_owned() else {
            return Ok(Auth::reject());
        };
        self.owner = Some((owner.clone(), slot));
        Ok(Auth::Accept)
    }

    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<()> {
        if let Some(auth) = self.auth.take() {
            let _ = auth.send(());
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool> {
        let Some((owner, _)) = &self.owner else {
            return Ok(false);
        };
        let Some(endpoint) = requested_endpoint(address, *port) else {
            return Ok(false);
        };
        if !owner.endpoints.contains(&endpoint) || self.listeners.contains_key(&endpoint) {
            return Ok(false);
        }

        let socket = match TcpListener::bind(endpoint).await {
            Ok(socket) => socket,
            Err(error) => {
                tracing::debug!(owner = %owner.name, %endpoint, %error, "SSH 反向监听绑定失败");
                return Ok(false);
            }
        };
        let request_address = Arc::<str>::from(address);
        let task = tokio::spawn(accept_forwarded(
            socket,
            request_address.clone(),
            *port,
            self.accepted.clone(),
            self.flow_slots.clone(),
            self.session_flows.clone(),
            self.abort.clone(),
        ));
        self.listeners.insert(
            endpoint,
            Listener {
                request_address,
                task,
            },
        );
        tracing::info!(owner = %owner.name, %endpoint, "SSH 反向监听已启用");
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
            listener.task.abort();
            if timeout(CLOSE_TIMEOUT, &mut listener.task).await.is_err() {
                bail!("关闭 SSH 反向监听超时");
            }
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

async fn accept_forwarded(
    listener: TcpListener,
    request_address: Arc<str>,
    port: u32,
    accepted: mpsc::Sender<PendingFlow>,
    flow_slots: Arc<Semaphore>,
    session_flows: Arc<Semaphore>,
    abort: Arc<Notify>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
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
        let flow = PendingFlow::new(
            stream,
            peer,
            request_address.clone(),
            port,
            local_slot,
            global_slot,
        );
        if let Err(mpsc::error::TrySendError::Closed(_)) = accepted.try_send(flow) {
            return;
        }
    }
}
