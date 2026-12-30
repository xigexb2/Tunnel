//! 按控制会话和工作中继配置隔离连接，按真实业务需求调度预热。

use anyhow::{Context, Result, ensure};
mod reserve;

use reserve::Reserve;
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tunnel_protocol::relay_protocol::{RelayProtocol, RelayProtocols};
use tunnel_transport::{ClientConnector, RelayClientTuning, RelayConnector, RelayFeatures, Socket};

/// 非复用预热连接数与物理复用承载数共用配置上限
pub const MAX_RELAY_POOL_SIZE: u8 = RelayConnector::MAX_POOL_SIZE;
const AUTO_RELAY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayOptions {
    pub endpoint: String,
    pub additional_endpoints: Vec<String>,
    pub automatic_fallback: Option<String>,
    /// 默认非复用组合的预热上限，各复用组合按传输负载调度承载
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
        // 两路各保留两秒握手预算，仅在主路失败后尝试备用连接。
        if probe_relay(&primary).await {
            return Ok((self.connect(tls)?, false));
        }
        let fallback =
            RelayConnector::with_tuning(fallback_endpoint, tls, self.features, self.tuning)?;
        if !probe_relay(&fallback).await {
            // 新证书可能要先通过控制认证才能拨号，保留认证后复探机会。
            return Ok((self.connect(tls)?, true));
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
    // 将握手状态放到堆中，限制启动任务的栈占用。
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

/// 连接池随控制会话销毁。已交付的工作流继续执行，未完成的拨号和后台补充取消。
struct RelayPool {
    access: Arc<RelayAccess>,
    _shutdown: watch::Sender<()>,
    _worker: JoinSet<()>,
}

impl RelayPool {
    fn start(connector: Arc<RelayConnector>, capacity: u8, timing: PoolTiming) -> Self {
        let (shutdown, stopped) = watch::channel(());
        let mut worker = JoinSet::new();
        // QUIC 和 Yamux 在传输层复用物理连接，预建未绑定的子流会干扰负载判断。
        let reserve = if capacity != 0 && !connector.is_multiplexed() {
            let reserve = Arc::new(Reserve::new(usize::from(capacity), timing));
            let handle = Arc::downgrade(&reserve);
            worker.spawn(reserve.run(connector.clone()));
            Some(handle)
        } else {
            None
        };
        Self {
            access: Arc::new(RelayAccess {
                connector,
                stopped,
                reserve,
            }),
            _shutdown: shutdown,
            _worker: worker,
        }
    }

    fn access(&self) -> Arc<RelayAccess> {
        self.access.clone()
    }
}

pub(super) struct RelayAccess {
    connector: Arc<RelayConnector>,
    stopped: watch::Receiver<()>,
    // 工作任务不延长整个备用队列的生命周期。
    reserve: Option<Weak<Reserve>>,
}

impl RelayAccess {
    /// 仅在控制会话有效时交付连接，工作票据由调用方单次提交。
    pub(super) async fn take(&self) -> Result<Socket> {
        let mut stopped = self.stopped.clone();
        tokio::select! {
            biased;
            _ = stopped.changed() => anyhow::bail!("工作连接对应的控制会话已结束"),
            result = async {
                match &self.reserve {
                    Some(handle) => {
                        let reserve = handle.upgrade().context("工作连接池已关闭")?;
                        reserve.take(&self.connector).await
                    }
                    None => self.connector.connect().await,
                }
            } => {
                // 拨号完成与控制会话退出可能发生在同一次轮询中，交付前再确认一次。
                stopped.has_changed().context("工作连接对应的控制会话已结束")?;
                result
            },
        }
    }
}
