//! 已认证管理端创建访问者映射前，短期持有待接管的 TCP 或 UDP 套接字。

use super::{Binding, ManagedVisitors, VisitorListener};
use std::{collections::BTreeMap, io::ErrorKind, time::Duration};
use tokio::time::Instant;
use tunnel_protocol::{
    Kind,
    managed_visitors::{self, ListenerReservation, ListenerStatus},
};

const RESERVATION_TTL: Duration = Duration::from_secs(15);

#[derive(Default)]
pub(super) struct Reservations(BTreeMap<Binding, Reservation>);

struct Reservation {
    path: String,
    listener: VisitorListener,
    deadline: Instant,
}

impl Reservations {
    pub(super) fn matches(&self, key: Binding, path: &str) -> bool {
        self.0
            .get(&key)
            .is_some_and(|reservation| reservation.path == path)
    }

    pub(super) fn take(&mut self, key: Binding, path: &str) -> Option<VisitorListener> {
        if !self.matches(key, path) {
            return None;
        }
        self.0.remove(&key).map(|reservation| reservation.listener)
    }
}

impl ManagedVisitors {
    pub(crate) fn next_reservation_expiration(&self) -> Option<Instant> {
        self.reservations.0.values().map(|item| item.deadline).min()
    }

    pub(crate) fn expire_reservations(&mut self) {
        let now = Instant::now();
        self.reservations.0.retain(|_, item| item.deadline > now);
    }

    pub(crate) fn reserve(&mut self, request: ListenerReservation) -> ListenerStatus {
        let ListenerReservation {
            id,
            path,
            listen,
            kind,
        } = request;
        if id.is_nil()
            || tunnel_protocol::validate_path(&path).is_err()
            || !managed_visitors::valid_listener(listen)
        {
            return ListenerStatus::Unavailable;
        }
        self.expire_reservations();
        let key = (listen, kind == Kind::Udp);
        if let Some(active) = self
            .listeners
            .get(&key)
            .filter(|active| !active.task.is_finished())
        {
            return if active.route.borrow().path == path {
                ListenerStatus::Reserved
            } else {
                ListenerStatus::Occupied
            };
        }
        if let Some(reserved) = self.reservations.0.get_mut(&key) {
            if reserved.path != path {
                return ListenerStatus::Occupied;
            }
            reserved.deadline = Instant::now() + RESERVATION_TTL;
            return ListenerStatus::Reserved;
        }
        if self.reservations.0.len() >= managed_visitors::MAX_ROUTES {
            return ListenerStatus::Unavailable;
        }
        match VisitorListener::reserve(listen, kind) {
            Ok(listener) => {
                self.reservations.0.insert(
                    key,
                    Reservation {
                        path,
                        listener,
                        deadline: Instant::now() + RESERVATION_TTL,
                    },
                );
                ListenerStatus::Reserved
            }
            Err(error) if error.kind() == ErrorKind::AddrInUse => ListenerStatus::Occupied,
            Err(error) => {
                tracing::debug!(%listen, %error, "无法预留客户端访问端口");
                ListenerStatus::Unavailable
            }
        }
    }
}
