//! 直连双方在认证控制连接确认路径，并由服务端更新租约

use anyhow::{Context, Result, ensure};
use std::time::Duration;
use tokio::time::timeout;
use tunnel_pki as pki;
use tunnel_protocol::{
    Request, Response,
    p2p::{LEASE_SECONDS, PATH_SELECTION_TIMEOUT},
};
use tunnel_session::State;
use tunnel_storage as store;
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

pub(super) const SIGNAL_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub(super) struct ControlIdentity {
    pub(super) device: String,
    pub(super) certificate: String,
    pub(super) generation: Uuid,
}

impl ControlIdentity {
    fn matches(&self, control: &tunnel_session::Control) -> bool {
        self.certificate == control.certificate && self.generation == control.generation
    }
}

pub(super) async fn reject(socket: &mut Socket, message: &str) -> Result<()> {
    send(
        socket,
        &Response::Error {
            message: message.into(),
        },
    )
    .await
}

pub(super) async fn send(socket: &mut Socket, response: &Response) -> Result<()> {
    timeout(SIGNAL_TIMEOUT, wire::send(socket, response)).await?
}

pub(super) async fn announce(
    visitor: &mut Socket,
    provider: &mut Socket,
    message: Response,
) -> Result<()> {
    // 先通知提供端。访问端收到确认后才从本地程序读取数据。
    send(provider, &message).await?;
    send(visitor, &message).await
}

pub(super) async fn commit(
    visitor: &mut Socket,
    provider: &mut Socket,
    expires_at: i64,
    select_path: bool,
    (replay_traffic, provider_audit, provider_replay): (bool, bool, bool),
    initial_lease: Option<[Response; 2]>,
) -> Result<()> {
    let provider_commit = if provider_replay {
        Response::P2pProviderAuditWithReport { expires_at }
    } else if provider_audit {
        Response::P2pProviderAudit { expires_at }
    } else {
        Response::P2pCommitted { expires_at }
    };
    send(provider, &provider_commit).await?;
    if let Some([_, response]) = &initial_lease {
        send(provider, response).await?;
    }
    if !select_path {
        send(visitor, &Response::P2pCommitted { expires_at }).await?;
        if let Some([response, _]) = &initial_lease {
            send(visitor, response).await?;
        }
        return Ok(());
    }
    let selected = if replay_traffic {
        Response::P2pSelectDirectWithReport { expires_at }
    } else {
        Response::P2pSelectDirect { expires_at }
    };
    send(visitor, &selected).await?;
    if let Some([response, _]) = &initial_lease {
        send(visitor, response).await?;
    }
    let selection = timeout(PATH_SELECTION_TIMEOUT, wire::receive(visitor))
        .await
        .context("等待访问端确认直连超时")??;
    ensure!(
        matches!(selection, Request::P2pDirectSelected),
        "访问端未确认直连"
    );
    Ok(())
}

pub(super) async fn authorize_lease(
    state: &State,
    peers: &[ControlIdentity; 2],
    limit: i64,
) -> Result<i64> {
    let (visitor, provider) = tokio::try_join!(
        store::authorize(&state.db, &peers[0].certificate),
        store::authorize(&state.db, &peers[1].certificate),
    )?;
    let controls = state.controls.lock().await;
    for peer in peers {
        ensure!(
            controls
                .get(&peer.device)
                .is_some_and(|control| peer.matches(control)),
            "控制身份代次已变化"
        );
    }
    let now = pki::now();
    let expires = limit
        .min(visitor.1)
        .min(provider.1)
        .min(now + LEASE_SECONDS);
    ensure!(expires > now, "直连授权已过期");
    Ok(expires)
}
