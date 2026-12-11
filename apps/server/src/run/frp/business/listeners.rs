//! 域名代理首次注册时从共享端口池取得监听租约，最后一个路由退出时归还。

use super::{Business, Protocol, http, streams};
use crate::run::frp_ingress::FrpIdentity;
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Weak},
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, watch},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(super) struct Listeners(Mutex<HashMap<Protocol, Tracked>>);

struct Tracked {
    lease: Weak<ListenerLease>,
    finished: CancellationToken,
}

pub(super) struct ListenerLease {
    owner: String,
    revoked: watch::Receiver<bool>,
    stop: CancellationToken,
    finished: CancellationToken,
}

impl ListenerLease {
    pub(super) async fn closed(&self) {
        self.finished.cancelled().await;
    }
}

impl Drop for ListenerLease {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Listeners {
    pub(super) async fn acquire(
        &self,
        business: &Arc<Business>,
        identity: &FrpIdentity,
        protocol: Protocol,
        address: SocketAddr,
    ) -> Result<Arc<ListenerLease>> {
        let mut listeners = self.0.lock().await;
        if let Some(old) = listeners.get(&protocol) {
            if let Some(lease) = old.lease.upgrade()
                && !old.finished.is_cancelled()
            {
                ensure!(lease.owner == identity.owner, "FRP 域名监听租约归属已变化");
                ensure!(!*lease.revoked.borrow(), "FRP 域名监听租约已被撤销");
                business
                    .ingress
                    .authorize_public(identity, address.port())
                    .await?;
                ensure!(
                    !old.finished.is_cancelled() && !*lease.revoked.borrow(),
                    "FRP 域名监听租约已被撤销"
                );
                return Ok(lease);
            }
            // 上一代先归还池端口，再绑定同一地址，避免重连抢占自己的旧租约。
            old.finished.cancelled().await;
        }
        let port = business.ingress.reserve_public(identity, address).await?;
        let stop = CancellationToken::new();
        let finished = CancellationToken::new();
        let lease = Arc::new(ListenerLease {
            owner: port.owner().to_owned(),
            revoked: port.revoked(),
            stop: stop.clone(),
            finished: finished.clone(),
        });
        let completion = finished.clone().drop_guard();
        let business = business.clone();
        tokio::spawn(async move {
            let _completion = completion;
            let port = port;
            let mut revoked = port.revoked();
            tokio::select! {
                biased;
                _ = stop.cancelled() => {},
                _ = revoked.wait_for(|revoked| *revoked) => {},
                result = serve(port.socket(), &business, protocol) => if let Err(error) = result {
                    tracing::warn!(%address, %error, "FRP 共享端口监听退出");
                },
            }
        });
        listeners.insert(
            protocol,
            Tracked {
                lease: Arc::downgrade(&lease),
                finished,
            },
        );
        Ok(lease)
    }
}

async fn serve(listener: &TcpListener, business: &Arc<Business>, protocol: Protocol) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (stream, peer) = result?;
                let Ok(permit) = business.slots.clone().try_acquire_owned() else { continue };
                let business = business.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let result = match protocol {
                        Protocol::Http => http::serve(stream, peer, business).await,
                        Protocol::Https => streams::https(stream, peer, &business).await,
                        Protocol::Connect => streams::connect(stream, peer, &business).await,
                        Protocol::Private => unreachable!("私有代理没有公共监听"),
                    };
                    if let Err(error) = result {
                        tracing::debug!(%peer, %error, "FRP 业务连接结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::warn!(%error, "FRP 业务任务异常退出");
            },
        }
    }
}
