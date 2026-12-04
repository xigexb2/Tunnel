//! 访问授权来自已下发监听且仍存活的当前控制会话

use crate::State;
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};
use tunnel_protocol::managed_visitors::{Config, Kind, Route};
use uuid::Uuid;

pub struct VisitorLease {
    grant: Uuid,
    state: watch::Sender<LeaseState>,
}

#[derive(Clone)]
struct LeaseState {
    expires: Instant,
    routes: Arc<HashMap<String, Route>>,
}

pub struct VisitorLife {
    route: Route,
    changes: watch::Receiver<LeaseState>,
}

impl VisitorLease {
    pub fn new(config: &Config) -> Self {
        let (state, _) = watch::channel(LeaseState {
            expires: Instant::now() + Duration::from_secs(u64::from(config.lease_seconds)),
            routes: Arc::new(
                config
                    .routes
                    .iter()
                    .map(|route| (route.path.clone(), route.clone()))
                    .collect(),
            ),
        });
        Self {
            grant: config.grant,
            state,
        }
    }

    fn subscribe(&self, path: &str, kind: Kind, grant: Uuid) -> Option<VisitorLife> {
        let current = self.state.borrow();
        if self.grant != grant || current.expires <= Instant::now() {
            return None;
        }
        let route = current
            .routes
            .get(path)
            .filter(|route| route.kind == kind)?
            .clone();
        Some(VisitorLife {
            route,
            changes: self.state.subscribe(),
        })
    }
}

impl VisitorLife {
    /// 接入方报告的业务地址仅供写入目标头，网关访问控制使用自身观测的连接地址。
    pub fn business_addresses(&self, peer: Option<SocketAddr>) -> Option<(SocketAddr, SocketAddr)> {
        peer.filter(|peer| {
            self.route.forward_source == Some(true)
                && tunnel_protocol::managed_visitors::valid_listener(*peer)
                && !peer.ip().is_unspecified()
        })
        .map(|peer| (peer, self.route.listen))
    }

    pub async fn cancelled(mut self) {
        loop {
            let deadline = {
                let current = self.changes.borrow_and_update();
                if current
                    .routes
                    .get(&self.route.path)
                    .is_none_or(|route| !route.same_entry(&self.route))
                {
                    return;
                }
                current.expires
            };
            tokio::select! {
                biased;
                changed = self.changes.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                _ = sleep_until(deadline) => return,
            }
        }
    }
}

impl State {
    pub async fn managed_visit(
        &self,
        device: &str,
        certificate: &str,
        path: &str,
        kind: Kind,
        grant: Uuid,
    ) -> Option<VisitorLife> {
        self.controls
            .lock()
            .await
            .get(device)
            .filter(|control| control.certificate == certificate && !control.commands.is_closed())
            .and_then(|control| control.visits.as_ref())
            .and_then(|lease| lease.subscribe(path, kind, grant))
    }
}

impl crate::Control {
    /// 调用方已核对并锁定本次已认证控制会话。
    pub fn replace_visitor_lease(&mut self, lease: Option<VisitorLease>) {
        match (&self.visits, &lease) {
            (Some(current), Some(refresh))
                if current.grant == refresh.grant
                    && current.state.borrow().expires > Instant::now() =>
            {
                current.state.send_replace(refresh.state.borrow().clone());
            }
            _ => self.visits = lease,
        }
    }
}
