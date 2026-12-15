//! 原生负载组在读取业务数据前选择已在线并能完成建连的目标。

use super::{Route, health::NativeHealth};
use crate::{
    direct::{Backend, direct_tcp, direct_udp},
    request_work_with_proxy,
};
use anyhow::{Context, Result, bail};
use std::{
    borrow::Cow,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout_at},
};
use tunnel_protocol::{Kind, proxy_protocol};
use tunnel_storage::{Mapping, NativeBackend, PublicHealthCheck, SERVER_PROVIDER};

const GROUP_DIAL_BUDGET: Duration = Duration::from_secs(8);
const GROUP_ATTEMPT_CAP: Duration = Duration::from_secs(2);

type Proxy = (proxy_protocol::Version, SocketAddr, SocketAddr);

pub(super) trait DirectTarget: Sized {
    const KIND: Kind;
    fn connect_target(
        endpoint: &str,
        proxy: Option<Proxy>,
    ) -> impl Future<Output = Result<Self>> + Send;
}

impl DirectTarget for TcpStream {
    const KIND: Kind = Kind::Tcp;

    async fn connect_target(endpoint: &str, proxy: Option<Proxy>) -> Result<Self> {
        direct_tcp(endpoint, proxy).await
    }
}

impl DirectTarget for UdpSocket {
    const KIND: Kind = Kind::Udp;

    async fn connect_target(endpoint: &str, _: Option<Proxy>) -> Result<Self> {
        // UDP 的 PROXY 头随每个报文发送。
        direct_udp(endpoint).await
    }
}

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

    pub(super) async fn dial<S: DirectTarget>(
        &self,
        route: &Route,
        addresses: Option<(SocketAddr, SocketAddr)>,
        preferred: Option<usize>,
    ) -> Result<(Backend<S>, usize)> {
        let dial = |index| async move {
            let mapping = if index == 0 {
                Cow::Borrowed(&route.mapping)
            } else {
                Cow::Owned(self.mapping(route, index))
            };
            if mapping.provider == SERVER_PROVIDER {
                let proxy = if let Some(version) = mapping.proxy_protocol {
                    let (source, destination) = addresses.context("服务器直连缺少真实接入地址")?;
                    Some((version, source, destination))
                } else {
                    None
                };
                return S::connect_target(&mapping.target, proxy)
                    .await
                    .map(Backend::Direct);
            }
            request_work_with_proxy(&route.state, &mapping, S::KIND, addresses)
                .await
                .map(|(bound, _)| Backend::Relay(Box::new(bound)))
        };
        if self.extra.is_empty() && self.health.is_none() {
            return Ok((dial(0).await?, 0));
        }
        let mut candidates = self.candidates(route, preferred).await;
        if candidates.is_empty() {
            bail!("原生映射没有在线且可用的目标");
        }
        if self.extra.is_empty() {
            return Ok((dial(0).await?, 0));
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
            if let Ok(Ok(bound)) = timeout_at(deadline, dial(index)).await {
                return Ok((bound, index));
            }
        }
        bail!("原生映射的可用目标均连接失败")
    }

    async fn candidates(&self, route: &Route, preferred: Option<usize>) -> Vec<usize> {
        let mut candidates = if route.mapping.provider == SERVER_PROVIDER {
            (0..=self.extra.len()).collect::<Vec<_>>()
        } else {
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
