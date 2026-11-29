//! 关联已认证的直连与中继请求，及时丢弃过期匹配。

use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use tunnel_session::{Traffic, VisitorRoute};
use uuid::Uuid;

const LIMIT: usize = 1024;
const TTL: Duration = Duration::from_secs(25);

#[derive(Default)]
pub(super) struct Attempts(Mutex<HashMap<Uuid, Attempt>>);

#[derive(PartialEq, Eq)]
pub(in crate::p2p) struct RouteKey<'a> {
    pub owner: &'a str,
    pub path: &'a str,
    pub device: &'a str,
    pub certificate: &'a str,
}

struct Attempt {
    owner: String,
    path: String,
    device: String,
    certificate: String,
    expires: Instant,
    route: VisitorRoute,
    traffic: Arc<Traffic>,
    generation: u64,
    failed: bool,
    relayed: bool,
}

impl Attempts {
    pub(super) fn begin(
        &self,
        id: Uuid,
        key: RouteKey<'_>,
        route: VisitorRoute,
        traffic: Arc<Traffic>,
        generation: u64,
    ) -> bool {
        let mut entries = self.lock();
        let now = Instant::now();
        if entries.len() >= LIMIT {
            entries.retain(|_, item| item.expires > now);
            if entries.len() >= LIMIT {
                return false;
            }
        }
        if let Entry::Vacant(slot) = entries.entry(id) {
            slot.insert(Attempt {
                owner: key.owner.into(),
                path: key.path.into(),
                device: key.device.into(),
                certificate: key.certificate.into(),
                expires: now + TTL,
                route,
                traffic,
                generation,
                failed: false,
                relayed: false,
            });
            return true;
        }
        false
    }

    pub(super) fn negotiation_finished(&self, id: Uuid, failed: bool) {
        let mut entries = self.lock();
        if let Entry::Occupied(mut item) = entries.entry(id) {
            if !failed || !item.get().valid() {
                item.remove();
            } else if item.get().relayed {
                item.remove().record_relay();
            } else {
                item.get_mut().failed = true;
            }
        }
    }

    pub(super) fn relayed(&self, id: Uuid, key: RouteKey<'_>) {
        let mut entries = self.lock();
        if let Entry::Occupied(mut item) = entries.entry(id)
            && item.get().key() == key
        {
            if !item.get().valid() {
                item.remove();
            } else if item.get().failed {
                item.remove().record_relay();
            } else {
                // 客户端与网关超时时钟不同，中继可能先于协商结束确认就绪。
                item.get_mut().relayed = true;
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Uuid, Attempt>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Attempt {
    fn key(&self) -> RouteKey<'_> {
        RouteKey {
            owner: &self.owner,
            path: &self.path,
            device: &self.device,
            certificate: &self.certificate,
        }
    }

    fn valid(&self) -> bool {
        self.expires > Instant::now() && self.route.is_current()
    }

    fn record_relay(self) {
        self.traffic.record_p2p_path(self.generation, true);
    }
}
