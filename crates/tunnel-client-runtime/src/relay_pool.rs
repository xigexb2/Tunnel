//! 按设备控制会话预热认证连接，工作票据仍按连接单次绑定

use anyhow::{Context, Result, ensure};
use futures_util::{FutureExt, StreamExt};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::{
    sync::Notify,
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval, timeout},
};
use tunnel_protocol::relay_protocol::{RelayProtocol, RelayProtocols};
use tunnel_transport::{ClientConnector, RelayClientTuning, RelayConnector, RelayFeatures, Socket};

/// 预热工作流数量与并行承载数量共用同一上限
pub const MAX_RELAY_POOL_SIZE: u8 = RelayConnector::MAX_POOL_SIZE;
const AUTO_RELAY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayOptions {
    pub endpoint: String,
    pub additional_endpoints: Vec<String>,
    pub automatic_fallback: Option<String>,
    /// 默认组合按此数量预热，各组合单独按此规模分配复用承载
    pub pool_size: u8,
    pub features: RelayFeatures,
    pub tuning: RelayClientTuning,
}

impl RelayOptions {
    pub(super) async fn connect_for_control(
        &self,
        tls: &ClientConnector,
    ) -> Result<(RelayConnectors, bool)> {
        let Some(fallback_endpoint) = &self.automatic_fallback else {
            return Ok((self.connect(tls)?, false));
        };
        let primary = RelayConnector::with_tuning(&self.endpoint, tls, self.features, self.tuning)?;
        let fallback =
            RelayConnector::with_tuning(fallback_endpoint, tls, self.features, self.tuning)?;
        let primary_ready = probe_relay(&primary);
        let fallback_ready = probe_relay(&fallback);
        tokio::pin!(primary_ready, fallback_ready);
        let (primary_ready, fallback_ready) = tokio::select! {
            ready = &mut primary_ready => (ready, !ready && fallback_ready.await),
            ready = &mut fallback_ready => (primary_ready.await, ready),
        };
        if primary_ready || !fallback_ready {
            return Ok((self.connect(tls)?, !primary_ready && !fallback_ready));
        }

        // 中继能力在控制握手前确定，工作票据始终使用网关选定的载体。
        tracing::info!("默认 KCP 中继暂不可用，已选用通过认证的备用中继");
        let mut selected = self.clone();
        selected.endpoint.clone_from(fallback_endpoint);
        selected
            .additional_endpoints
            .retain(|endpoint| endpoint != fallback_endpoint);
        Ok((selected.connect(tls)?, false))
    }

    pub(super) fn connect(&self, tls: &ClientConnector) -> Result<RelayConnectors> {
        ensure!(
            self.pool_size <= MAX_RELAY_POOL_SIZE,
            "工作连接池不能超过 {MAX_RELAY_POOL_SIZE} 条"
        );
        let default = RelayProtocol::from_endpoint(&self.endpoint)?;
        let mut protocols = RelayProtocols::new(default);
        let mut connectors = HashMap::new();
        for (index, endpoint) in std::iter::once(&self.endpoint)
            .chain(&self.additional_endpoints)
            .enumerate()
        {
            let protocol = RelayProtocol::from_endpoint(endpoint)?;
            if index != 0 {
                protocols.insert(protocol)?;
            }
            for compression in [false, true] {
                let features = RelayFeatures {
                    multiplex: self.features.multiplex,
                    compression,
                };
                connectors.insert(
                    (protocol, compression),
                    Arc::new(RelayConnector::with_pool(
                        endpoint,
                        tls,
                        features,
                        self.tuning,
                        self.pool_size,
                    )?),
                );
            }
        }
        Ok(RelayConnectors {
            protocols,
            connectors,
            default_compression: self.features.compression,
            capacity: self.pool_size,
            timing: PoolTiming {
                idle: Duration::from_millis(u64::from(self.tuning.pool_idle_ms)),
                refill: Duration::from_millis(u64::from(self.tuning.pool_refill_ms)),
            },
        })
    }
}

async fn probe_relay(connector: &RelayConnector) -> bool {
    // 探测同时持有两路握手，将传输状态放入堆中以限制启动任务的栈占用。
    let connection = Box::pin(connector.connect());
    match timeout(AUTO_RELAY_PROBE_TIMEOUT, connection).await {
        Ok(Ok(_)) => true,
        Ok(Err(error)) => {
            tracing::debug!(%error, "自动中继连接探测失败");
            false
        }
        Err(_) => {
            tracing::debug!("自动中继连接探测超时");
            false
        }
    }
}

pub(super) struct RelayConnectors {
    pub(super) protocols: RelayProtocols,
    connectors: HashMap<(RelayProtocol, bool), Arc<RelayConnector>>,
    pub(super) default_compression: bool,
    capacity: u8,
    timing: PoolTiming,
}

#[derive(Clone, Copy)]
struct PoolTiming {
    idle: Duration,
    refill: Duration,
}

impl RelayConnectors {
    pub(super) fn start(&self) -> RelayPools {
        let default = (self.protocols.default_protocol(), self.default_compression);
        let pools = self
            .connectors
            .iter()
            .map(|(&profile, connector)| {
                let capacity = if profile == default { self.capacity } else { 0 };
                (
                    profile,
                    RelayPool::start(connector.clone(), capacity, self.timing),
                )
            })
            .collect();
        RelayPools { default, pools }
    }
}

pub(super) struct RelayPools {
    default: (RelayProtocol, bool),
    pools: HashMap<(RelayProtocol, bool), RelayPool>,
}

impl RelayPools {
    pub(super) fn access(
        &self,
        protocol: Option<RelayProtocol>,
        compression: Option<bool>,
    ) -> Option<Arc<RelayAccess>> {
        let profile = (
            protocol.unwrap_or(self.default.0),
            compression.unwrap_or(self.default.1),
        );
        self.pools.get(&profile).map(RelayPool::access)
    }
}

pub(super) struct RelayPool {
    access: Arc<RelayAccess>,
    _worker: JoinSet<()>,
}

impl RelayPool {
    fn start(connector: Arc<RelayConnector>, capacity: u8, timing: PoolTiming) -> Self {
        let (mut worker, access) = (
            JoinSet::new(),
            Arc::new(RelayAccess {
                connector,
                idle: Mutex::new(Some(VecDeque::with_capacity(usize::from(capacity)))),
                refill: Notify::new(),
            }),
        );
        if capacity != 0 {
            worker.spawn(access.clone().fill(usize::from(capacity), timing));
        }
        Self {
            access,
            _worker: worker,
        }
    }

    pub(super) fn access(&self) -> Arc<RelayAccess> {
        self.access.clone()
    }
}

impl Drop for RelayPool {
    fn drop(&mut self) {
        // 存量业务持有访问句柄。控制会话退出后，旧凭据不得再借出闲置连接
        self.access
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
}

pub(super) struct RelayAccess {
    connector: Arc<RelayConnector>,
    idle: Mutex<Option<VecDeque<Idle>>>,
    refill: Notify,
}

impl RelayAccess {
    pub(super) async fn take(&self) -> Result<Socket> {
        {
            let mut guard = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
            let idle = guard.as_mut().context("工作连接对应的控制会话已结束")?;
            while let Some(mut entry) = idle.pop_front() {
                self.refill.notify_one();
                if entry.expires > Instant::now() && entry.socket.next().now_or_never().is_none() {
                    tracing::debug!("工作连接池命中");
                    return Ok(entry.socket);
                }
            }
        }
        tracing::debug!("工作连接使用即时拨号");
        self.connector.connect().await
    }

    async fn fill(self: Arc<Self>, capacity: usize, timing: PoolTiming) {
        let mut tick = interval(timing.refill);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut dialing = JoinSet::new();
        let mut retry_after = Instant::now();
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.refill.notified() => {}
                Some(result) = dialing.join_next() => match result {
                    Ok(Ok(socket)) => {
                        let expires = Instant::now() + timing.idle;
                        let mut guard = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
                        let Some(idle) = guard.as_mut() else { return };
                        idle.push_back(Idle { socket, expires });
                        tracing::debug!("工作连接池补充完成");
                    }
                    Ok(Err(error)) => {
                        tracing::debug!(%error, "工作连接池预热失败");
                        retry_after = Instant::now() + timing.refill;
                    }
                    Err(error) => {
                        tracing::debug!(%error, "工作连接池任务已结束");
                        retry_after = Instant::now() + timing.refill;
                    }
                }
            }
            let missing = {
                let mut guard = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(idle) = guard.as_mut() else { return };
                let now = Instant::now();
                idle.retain(|entry| entry.expires > now);
                if now < retry_after {
                    continue;
                }
                capacity.saturating_sub(idle.len() + dialing.len())
            };
            for _ in 0..missing {
                let connector = self.connector.clone();
                dialing.spawn(async move { connector.connect().await });
            }
        }
    }
}

struct Idle {
    socket: Socket,
    expires: Instant,
}
