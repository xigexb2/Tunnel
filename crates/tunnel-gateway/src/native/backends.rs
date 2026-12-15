//! 原生负载组在读取业务数据前选择已在线并能完成建连的目标。

use super::{Route, health::NativeHealth};
use crate::request_work_with_proxy;
use anyhow::{Result, bail};
use std::{
    borrow::Cow,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::time::{Instant, timeout_at};
use tunnel_protocol::Kind;
use tunnel_session::Bound;
use tunnel_storage::{Mapping, NativeBackend, PublicHealthCheck};

const GROUP_DIAL_BUDGET: Duration = Duration::from_secs(8);
const GROUP_ATTEMPT_CAP: Duration = Duration::from_secs(2);

pub(super) struct Backends {
    extra: Vec<NativeBackend>,
    cursor: AtomicUsize,
    pub(super) health: Option<NativeHealth>,
}

impl Backends {
    pub(super) fn new(extra: Vec<NativeBackend>, check: Option<PublicHealthCheck>) -> Self {
        let health = check.map(|check| NativeHealth::new(check, extra.len() + 1));
        Self {
            extra,
            cursor: AtomicUsize::new(0),
            health,
        }
    }

    pub(super) fn extra(&self) -> &[NativeBackend] {
        &self.extra
    }

    pub(super) fn provider<'a>(&'a self, route: &'a Route, index: usize) -> &'a str {
        if index == 0 {
            &route.mapping.provider
        } else {
            &self.extra[index - 1].provider
        }
    }

    pub(super) fn mapping(&self, route: &Route, index: usize) -> Mapping {
        let mut mapping = route.mapping.clone();
        if index != 0 {
            let backend = &self.extra[index - 1];
            mapping.provider.clone_from(&backend.provider);
            mapping.target = backend.target.to_string();
        }
        mapping
    }

    pub(super) async fn dial(
        &self,
        route: &Route,
        kind: Kind,
        addresses: Option<(SocketAddr, SocketAddr)>,
        preferred: Option<usize>,
    ) -> Result<(Bound, usize)> {
        let dial = |index| async move {
            let mapping = if index == 0 {
                Cow::Borrowed(&route.mapping)
            } else {
                Cow::Owned(self.mapping(route, index))
            };
            request_work_with_proxy(&route.state, &mapping, kind, addresses).await
        };
        if self.extra.is_empty() && self.health.is_none() {
            return Ok((dial(0).await?.0, 0));
        }
        let mut candidates = self.candidates(route, preferred).await;
        if candidates.is_empty() {
            bail!("原生映射没有在线且可用的目标");
        }
        if self.extra.is_empty() {
            return Ok((dial(0).await?.0, 0));
        }
        let limit = Instant::now() + GROUP_DIAL_BUDGET;
        while let Some(index) = candidates.pop() {
            let now = Instant::now();
            if now >= limit {
                break;
            }
            let deadline = if candidates.is_empty() {
                limit
            } else {
                now + ((limit - now) / (candidates.len() as u32 + 1)).min(GROUP_ATTEMPT_CAP)
            };
            // 工作连接确认成功前不发送业务数据，失败切换不会重放首包。
            if let Ok(Ok((bound, _))) = timeout_at(deadline, dial(index)).await {
                return Ok((bound, index));
            }
        }
        bail!("原生映射的可用目标均连接失败")
    }

    async fn candidates(&self, route: &Route, preferred: Option<usize>) -> Vec<usize> {
        let mut candidates = {
            let controls = route.state.controls.lock().await;
            (0..=self.extra.len())
                .filter(|&index| controls.contains_key(self.provider(route, index)))
                .collect::<Vec<_>>()
        };
        let boundary = self
            .health
            .as_ref()
            .map_or(candidates.len(), |health| health.rank(&mut candidates));
        if let Some(position) = candidates
            .iter()
            .position(|&candidate| Some(candidate) == preferred)
        {
            let member = candidates.remove(position);
            candidates.insert(0, member);
        } else if !candidates.is_empty() {
            // 各优先级独立轮询，避免故障成员的份额集中落到紧邻的健康成员。
            let cursor = self.cursor.fetch_add(1, Ordering::Relaxed);
            let (healthy, pending) = candidates.split_at_mut(boundary);
            for group in [healthy, pending] {
                if !group.is_empty() {
                    group.rotate_left(cursor % group.len());
                }
            }
        }
        candidates.reverse();
        candidates
    }
}
