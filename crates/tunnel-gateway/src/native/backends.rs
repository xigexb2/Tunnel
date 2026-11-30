//! 原生 TCP 多目标在有界时间内建立首条可用工作连接。

use super::Route;
use crate::request_work_with_proxy;
use anyhow::{Result, bail};
use std::{
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::time::{Instant, timeout_at};
use tunnel_protocol::Kind;
use tunnel_session::Bound;
use tunnel_storage::NativeBackend;

const GROUP_DIAL_BUDGET: Duration = Duration::from_secs(8);
const GROUP_ATTEMPT_CAP: Duration = Duration::from_secs(2);

pub(super) struct TcpBackends {
    extra: Vec<NativeBackend>,
    cursor: AtomicUsize,
}

impl TcpBackends {
    pub(super) fn new(extra: Vec<NativeBackend>) -> Self {
        Self {
            extra,
            cursor: AtomicUsize::new(0),
        }
    }

    pub(super) fn extra(&self) -> &[NativeBackend] {
        &self.extra
    }

    pub(super) async fn dial<'a>(
        &'a self,
        route: &'a Route,
        addresses: Option<(SocketAddr, SocketAddr)>,
    ) -> Result<(Bound, &'a str)> {
        if self.extra.is_empty() {
            let (bound, _) = request_work_with_proxy(
                &route.state,
                &route.mapping,
                Kind::Tcp,
                false,
                false,
                addresses,
            )
            .await?;
            return Ok((bound, &route.mapping.provider));
        }
        let mut candidates = {
            let controls = route.state.controls.lock().await;
            std::iter::once(None)
                .chain(self.extra.iter().map(Some))
                .filter(|entry| {
                    controls
                        .contains_key(entry.map_or(&route.mapping.provider, |item| &item.provider))
                })
                .collect::<Vec<_>>()
        };
        if candidates.is_empty() {
            bail!("原生 TCP 映射无在线目标");
        }
        let offset = self.cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
        candidates.rotate_left(offset);
        let limit = Instant::now() + GROUP_DIAL_BUDGET;
        let count = candidates.len();
        for (position, backend) in candidates.into_iter().enumerate() {
            let now = Instant::now();
            if now >= limit {
                break;
            }
            let left = (count - position) as u32;
            let deadline = if left == 1 {
                limit
            } else {
                now + ((limit - now) / left).min(GROUP_ATTEMPT_CAP)
            };
            // 目标确认可用后才开始读入业务数据，因此失败切换不会重放业务请求。
            let dial = async {
                let mut mapping = route.mapping.clone();
                if let Some(backend) = backend {
                    mapping.provider.clone_from(&backend.provider);
                    mapping.target = backend.target.to_string();
                }
                request_work_with_proxy(&route.state, &mapping, Kind::Tcp, false, false, addresses)
                    .await
            };
            if let Ok(Ok((bound, _))) = timeout_at(deadline, dial).await {
                let provider = backend.map_or(&route.mapping.provider, |item| &item.provider);
                return Ok((bound, provider));
            }
        }
        bail!("原生 TCP 映射的在线目标均连接失败")
    }
}
