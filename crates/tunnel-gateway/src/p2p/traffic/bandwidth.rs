//! 对已认证的 XTCP 提供端发布链路限速，确认超时后结束该直连。

use super::send;
use anyhow::{Context, Result, bail, ensure};
use std::future::pending;
use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};
use tunnel_protocol::{Response, bandwidth::DeviceBandwidthLimits};
use tunnel_session::ActiveLink;
use tunnel_transport::Socket;

/// 每次只等待一个确认，此间覆盖的旧值不再重复发送。
pub(super) struct Updates {
    limits: watch::Receiver<DeviceBandwidthLimits>,
    sent: DeviceBandwidthLimits,
    sequence: u64,
    deadline: Option<Instant>,
}

impl Updates {
    pub(super) fn new(active: &ActiveLink) -> Self {
        Self {
            limits: active.subscribe_bandwidth(),
            sent: DeviceBandwidthLimits::default(),
            sequence: 0,
            deadline: None,
        }
    }

    /// 等待覆盖值变化，或等待已经发出的命令超过确认期限。
    pub(super) async fn next(updates: Option<&mut Self>) -> Result<DeviceBandwidthLimits> {
        let Some(updates) = updates else {
            return pending().await;
        };
        if let Some(deadline) = updates.deadline {
            sleep_until(deadline).await;
            bail!("XTCP 提供端未确认链路限速");
        }
        loop {
            let latest = *updates.limits.borrow_and_update();
            if latest != updates.sent {
                return Ok(latest);
            }
            updates.limits.changed().await?;
        }
    }

    /// 仅在写入对方控制流成功后开始计算确认时限。
    pub(super) async fn send(
        &mut self,
        provider: &mut Socket,
        limits: DeviceBandwidthLimits,
    ) -> Result<()> {
        let sequence = self
            .sequence
            .checked_add(1)
            .context("XTCP 链路限速序号耗尽")?;
        send(provider, &Response::P2pLinkBandwidth { sequence, limits }).await?;
        self.sequence = sequence;
        self.sent = limits;
        self.deadline = Some(Instant::now() + super::SIGNAL_TIMEOUT);
        Ok(())
    }

    pub(super) fn confirm(&mut self, sequence: u64) -> Result<()> {
        ensure!(
            self.deadline.is_some() && sequence == self.sequence,
            "XTCP 链路限速确认序号无效"
        );
        self.deadline = None;
        Ok(())
    }
}
