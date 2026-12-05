//! 已建立连接按映射预算、逐连接默认值和单链路上限扣减流量

use std::{sync::atomic::Ordering, time::Duration};
use tokio::{
    sync::watch,
    time::{Instant, sleep},
};

use super::{
    CONNECTION_LIMITED, DirectionState, ExceedsBurst, MAPPING_LIMITED, MappingBucket, RateState,
    Reservation,
    provider::{self, ProviderRate, RatePolicy},
    scaled_bytes,
};

/// 两个独立方向可分别由相反方向的转发任务持有
pub struct ConnectionBandwidth<'a> {
    pub ingress: ConnectionBucket<'a>,
    pub egress: ConnectionBucket<'a>,
}

/// 连接在单个方向使用的独享预算和映射总预算
pub struct ConnectionBucket<'a> {
    mapping: &'a MappingBucket,
    defaults: Option<&'a ProviderRate>,
    limit: Option<&'a ProviderRate>,
    credit: Option<RateState>,
    limit_credit: Option<RateState>,
}

impl<'a> ConnectionBucket<'a> {
    pub(super) fn new(
        mapping: &'a MappingBucket,
        defaults: Option<&'a ProviderRate>,
        limit: Option<&'a ProviderRate>,
    ) -> Self {
        Self {
            mapping,
            defaults,
            limit,
            credit: None,
            limit_credit: None,
        }
    }

    /// 申请完整数据报的两级预算，任一级不足时均不扣减
    pub fn try_acquire(&mut self, bytes: u64) -> bool {
        bytes == 0 || self.flags() == 0 || matches!(self.reserve(bytes), Ok(Reservation::Ready))
    }

    /// 流式转发按映射排队，逐连接等待不占用其他连接的发送次序
    pub async fn acquire(&mut self, bytes: u64) -> Result<(), ExceedsBurst> {
        if bytes == 0 || self.flags() == 0 {
            return Ok(());
        }
        let mut changed = self.mapping.changed.subscribe();
        let mut default_changed = self.defaults.map(ProviderRate::subscribe);
        let mut limit_changed = self.limit.map(ProviderRate::subscribe);
        loop {
            let flags = self.flags();
            let turn = if flags & MAPPING_LIMITED != 0 {
                if flags & CONNECTION_LIMITED != 0 {
                    let local_wait = {
                        let state = self.mapping.state();
                        self.connection_wait(bytes, &state, Instant::now())?
                    };
                    if let Some(delay) = local_wait {
                        // 同步锁在等待前释放，避免慢连接占用映射队列
                        wait(
                            &mut changed,
                            &mut default_changed,
                            &mut limit_changed,
                            delay,
                        )
                        .await;
                        continue;
                    }
                }
                Some(self.mapping.turn.lock().await)
            } else {
                None
            };
            loop {
                match self.reserve(bytes)? {
                    Reservation::Ready => return Ok(()),
                    Reservation::ConnectionWait(delay) => {
                        // 排队时策略可能收紧，释放发送次序后再等连接额度。
                        drop(turn);
                        wait(
                            &mut changed,
                            &mut default_changed,
                            &mut limit_changed,
                            delay,
                        )
                        .await;
                        break;
                    }
                    Reservation::MappingWait(delay) if turn.is_some() => {
                        wait(
                            &mut changed,
                            &mut default_changed,
                            &mut limit_changed,
                            delay,
                        )
                        .await;
                    }
                    Reservation::MappingWait(_) => break,
                }
            }
        }
    }

    fn flags(&self) -> u8 {
        let flags = self.mapping.limited.load(Ordering::Acquire);
        if flags & CONNECTION_LIMITED == 0
            && (self.defaults.is_some_and(ProviderRate::active)
                || self.limit.is_some_and(ProviderRate::active))
        {
            flags | CONNECTION_LIMITED
        } else {
            flags
        }
    }

    fn connection_wait(
        &mut self,
        bytes: u64,
        state: &DirectionState,
        now: Instant,
    ) -> Result<Option<Duration>, ExceedsBurst> {
        let (rate, changed_at) = match (state.connection_rate, self.defaults) {
            (None, Some(defaults)) => {
                let (rate, updated_at) = defaults.current();
                (rate, state.connection_changed_at.max(updated_at))
            }
            (rate, _) => (rate, state.connection_changed_at),
        };
        RateState::replace(&mut self.credit, rate, changed_at);
        if let Some(limit) = self.limit {
            let (rate, changed_at) = limit.current();
            RateState::replace(&mut self.limit_credit, rate, changed_at);
        }
        let mut longest = None;
        for credit in [&mut self.credit, &mut self.limit_credit]
            .into_iter()
            .flatten()
        {
            longest = longest.max(credit.delay(bytes, now)?);
        }
        Ok(longest)
    }

    fn reserve(&mut self, bytes: u64) -> Result<Reservation, ExceedsBurst> {
        let mut state = self.mapping.state();
        let now = Instant::now();
        if let Some(delay) = self.connection_wait(bytes, &state, now)? {
            return Ok(Reservation::ConnectionWait(delay));
        }
        let cost = scaled_bytes(bytes);
        if let Some(shared) = &mut state.credit {
            if let Some(delay) = shared.delay(bytes, now)? {
                return Ok(Reservation::MappingWait(delay));
            }
            shared.credit -= cost;
        }
        for credit in [&mut self.credit, &mut self.limit_credit]
            .into_iter()
            .flatten()
        {
            credit.credit -= cost;
        }
        Ok(Reservation::Ready)
    }
}

async fn wait(
    changed: &mut watch::Receiver<()>,
    default_changed: &mut Option<watch::Receiver<RatePolicy>>,
    limit_changed: &mut Option<watch::Receiver<RatePolicy>>,
    delay: Duration,
) {
    tokio::select! {
        _ = changed.changed() => (),
        _ = provider::changed(default_changed) => (),
        _ = provider::changed(limit_changed) => (),
        _ = sleep(delay) => (),
    }
}
