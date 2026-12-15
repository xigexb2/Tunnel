//! 域名代理首次注册时从共享端口池取得监听租约，最后一个路由退出时归还。

use super::{Business, Protocol, http, streams};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex as SyncMutex, Weak},
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, watch},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use tunnel_gateway::CompatPort;

#[derive(Default)]
pub(super) struct Listeners {
    reservations: Mutex<HashMap<ListenerKind, Tracked>>,
    shared: SyncMutex<HashMap<Protocol, Weak<SharedRoutes>>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ListenerKind {
    Control,
    Dedicated(Protocol),
}

struct Tracked {
    lease: Weak<ListenerLease>,
    finished: CancellationToken,
}

pub(super) struct ListenerLease {
    revoked: watch::Receiver<bool>,
    stop: CancellationToken,
    finished: CancellationToken,
}

impl ListenerLease {
    /// 确认端口预留有效且监听尚未停止
    pub(super) fn active(&self) -> bool {
        !self.stop.is_cancelled() && !self.finished.is_cancelled() && !*self.revoked.borrow()
    }

    /// 等待监听结束并归还端口
    pub(super) async fn closed(&self) {
        self.finished.cancelled().await;
    }
}

impl Drop for ListenerLease {
    /// 最后一个代理结束后停止独立监听或释放复用端口
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// 已提交的同类路由持有此对象，最后一条路由退出时关闭关联前端连接
pub(super) struct SharedRoutes {
    lease: Weak<ListenerLease>,
    stopped: CancellationToken,
}

impl Drop for SharedRoutes {
    /// 连接只持有取消令牌，不延长路由的寿命
    fn drop(&mut self) {
        self.stopped.cancel();
    }
}

pub(super) struct SharedConnection {
    stopped: CancellationToken,
    revoked: watch::Receiver<bool>,
    finished: CancellationToken,
}

impl SharedConnection {
    /// 等待此类业务路由消失、端口撤销或监听结束
    pub(super) async fn closed(mut self) {
        tokio::select! {
            _ = self.stopped.cancelled() => {},
            _ = self.finished.cancelled() => {},
            _ = self.revoked.wait_for(|revoked| *revoked) => {},
        }
    }
}

enum Reservation {
    Control(CompatPort<()>),
    Dedicated(CompatPort<TcpListener>, Protocol),
}

impl Listeners {
    /// 首次预留域名端口，或在重新核对授权后复用同一监听租约
    pub(super) async fn acquire(
        &self,
        business: &Arc<Business>,
        protocol: Protocol,
        address: SocketAddr,
        shared: bool,
    ) -> Result<Arc<ListenerLease>> {
        let key = if shared {
            ListenerKind::Control
        } else {
            ListenerKind::Dedicated(protocol)
        };
        let mut listeners = self.reservations.lock().await;
        if let Some(old) = listeners.get(&key) {
            if let Some(lease) = old.lease.upgrade()
                && !old.finished.is_cancelled()
            {
                ensure!(lease.active(), "FRP 域名监听租约已被撤销");
                business.ingress.authorize_public(address.port()).await?;
                ensure!(lease.active(), "FRP 域名监听租约已被撤销");
                return Ok(lease);
            }
            // 上一代先归还池端口，再绑定同一地址，避免重连抢占自己的旧租约。
            old.finished.cancelled().await;
        }
        let port = if shared {
            Reservation::Control(business.ingress.reserve_shared_public(address).await?)
        } else {
            Reservation::Dedicated(business.ingress.reserve_public(address).await?, protocol)
        };
        let mut revoked = match &port {
            Reservation::Control(port) => port.revoked(),
            Reservation::Dedicated(port, _) => port.revoked(),
        };
        let stop = CancellationToken::new();
        let finished = CancellationToken::new();
        let lease = Arc::new(ListenerLease {
            revoked: revoked.clone(),
            stop: stop.clone(),
            finished: finished.clone(),
        });
        let completion = finished.clone().drop_guard();
        let business = business.clone();
        tokio::spawn(async move {
            let _completion = completion;
            let port = port;
            tokio::select! {
                biased;
                _ = stop.cancelled() => {},
                _ = revoked.wait_for(|revoked| *revoked) => {},
                result = async {
                    match &port {
                        Reservation::Control(_) => std::future::pending().await,
                        Reservation::Dedicated(port, protocol) => serve(port.socket(), &business, *protocol).await,
                    }
                } => if let Err(error) = result {
                    tracing::warn!(%address, %error, "FRP 共享端口监听退出");
                },
            }
        });
        listeners.insert(
            key,
            Tracked {
                lease: Arc::downgrade(&lease),
                finished,
            },
        );
        Ok(lease)
    }

    /// 在路由提交后开启对应的控制端口业务分流
    pub(super) fn activate_shared(
        &self,
        protocol: Protocol,
        listener: &Arc<ListenerLease>,
    ) -> Arc<SharedRoutes> {
        let mut shared = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lease = Arc::downgrade(listener);
        if let Some(active) = shared.get(&protocol).and_then(Weak::upgrade)
            && active.lease.ptr_eq(&lease)
        {
            return active;
        }
        let routes = Arc::new(SharedRoutes {
            lease,
            stopped: CancellationToken::new(),
        });
        shared.insert(protocol, Arc::downgrade(&routes));
        routes
    }

    /// 接入已开启的协议分流，且不保留能够延迟释放端口的租约
    pub(super) fn shared_connection(&self, protocol: Protocol) -> Result<SharedConnection> {
        let shared = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let routes = shared
            .get(&protocol)
            .and_then(Weak::upgrade)
            .context("FRP 共享入口尚未注册对应业务路由")?;
        let lease = routes
            .lease
            .upgrade()
            .filter(|lease| lease.active())
            .context("FRP 共享入口租约已结束")?;
        Ok(SharedConnection {
            stopped: routes.stopped.clone(),
            revoked: lease.revoked.clone(),
            finished: lease.finished.clone(),
        })
    }
}

/// 在独立业务端口接收并处理访客连接
async fn serve(listener: &TcpListener, business: &Arc<Business>, protocol: Protocol) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result = tunnel_transport::accept_tcp(listener) => {
                let (stream, peer) = result?;
                let Ok(permit) = business.slots.clone().try_acquire_owned() else { continue };
                let business = business.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let result = match protocol {
                        Protocol::Http => http::serve(Box::new(stream), peer, business).await,
                        Protocol::Https => async {
                            let local = stream.local_addr()?;
                            streams::https(Box::new(stream), peer, local, &business).await
                        }.await,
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
