//! 授权快照和可永久撤销的公钥及监听许可

use std::{
    collections::{HashMap, HashSet},
    hash::Hash,
    net::SocketAddr,
    sync::Arc,
};

use tokio::sync::{Semaphore, watch};

use super::config::{UserConfig, UsersConfig};

const MAX_USER_SESSIONS: usize = 4;

#[derive(Clone)]
pub(super) struct Grant(watch::Sender<bool>);

impl Default for Grant {
    fn default() -> Self {
        Self(watch::Sender::new(false))
    }
}

impl Grant {
    pub(super) fn is_revoked(&self) -> bool {
        *self.0.borrow()
    }

    pub(super) async fn revoked(&self) {
        let _ = self.0.subscribe().wait_for(|revoked| *revoked).await;
    }

    fn revoke(&self) {
        self.0.send_replace(true);
    }
}

pub(super) struct User {
    pub(super) keys: HashMap<[u8; 32], Grant>,
    pub(super) endpoints: HashMap<SocketAddr, Grant>,
    pub(super) sessions: Arc<Semaphore>,
}

pub(super) struct Policy(watch::Sender<HashMap<String, Arc<User>>>);

impl Policy {
    pub(super) fn new(users: UsersConfig) -> Self {
        let policy = Self(watch::Sender::new(HashMap::new()));
        policy.replace(users);
        policy
    }

    pub(super) fn user(&self, username: &str) -> Option<Arc<User>> {
        self.0.borrow().get(username).cloned()
    }

    pub(super) fn replace(&self, users: UsersConfig) {
        // 独占更新期间撤销旧许可并发布完整快照，鉴权只读取同一个版本
        self.0.send_modify(|current| {
            let mut next = HashMap::with_capacity(users.len());
            for (name, UserConfig { endpoints, keys }) in users {
                let prior = current.remove(&name);
                let (old_endpoints, old_keys, sessions) = prior.as_deref().map_or_else(
                    || (None, None, Arc::new(Semaphore::new(MAX_USER_SESSIONS))),
                    |user| {
                        (
                            Some(&user.endpoints),
                            Some(&user.keys),
                            user.sessions.clone(),
                        )
                    },
                );
                let endpoints = update_grants(endpoints, old_endpoints);
                let keys = update_grants(keys, old_keys);
                next.insert(
                    name,
                    Arc::new(User {
                        endpoints,
                        keys,
                        sessions,
                    }),
                );
            }
            for user in current.values() {
                user.keys.values().for_each(Grant::revoke);
                user.endpoints.values().for_each(Grant::revoke);
            }
            *current = next;
        });
    }
}

fn update_grants<K: Eq + Hash>(
    allowed: HashSet<K>,
    previous: Option<&HashMap<K, Grant>>,
) -> HashMap<K, Grant> {
    if let Some(previous) = previous {
        for (key, grant) in previous {
            if !allowed.contains(key) {
                grant.revoke();
            }
        }
    }
    allowed
        .into_iter()
        .map(|key| {
            let grant = previous
                .and_then(|old| old.get(&key))
                .cloned()
                .unwrap_or_default();
            (key, grant)
        })
        .collect()
}
