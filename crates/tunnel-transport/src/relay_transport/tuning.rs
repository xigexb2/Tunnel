//! 每个工作中继角色的传输参数及安全上限。

use super::multiplex::MAX_STREAMS;
use anyhow::{Result, ensure};
use serde::Deserialize;
use socket2::{SockRef, TcpKeepalive};
use std::time::Duration;
use tokio::net::TcpStream;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelayTransportTuning {
    pub tcp_keepalive_secs: u16,
    pub quic_idle_timeout_secs: u16,
    pub quic_keepalive_secs: Option<u16>,
    pub kcp_mtu: u16,
    pub kcp_idle_timeout_secs: u16,
}

impl Default for RelayTransportTuning {
    fn default() -> Self {
        Self {
            tcp_keepalive_secs: 0,
            quic_idle_timeout_secs: 300,
            quic_keepalive_secs: None,
            kcp_mtu: 1200,
            kcp_idle_timeout_secs: 300,
        }
    }
}

impl RelayTransportTuning {
    pub fn validate(self) -> Result<()> {
        ensure!(
            self.tcp_keepalive_secs == 0 || (5..=600).contains(&self.tcp_keepalive_secs),
            "中继 TCP 保活必须为 0 或 5 至 600 秒"
        );
        ensure!(
            (10..=900).contains(&self.quic_idle_timeout_secs),
            "QUIC 空闲超时必须为 10 至 900 秒"
        );
        ensure!(
            self.quic_keepalive_secs.is_none_or(|keepalive| {
                keepalive == 0 || (1..self.quic_idle_timeout_secs).contains(&keepalive)
            }),
            "QUIC 保活间隔须小于本端空闲超时，0 表示关闭"
        );
        ensure!(
            (576..=1400).contains(&self.kcp_mtu),
            "KCP MTU 必须为 576 至 1400 字节"
        );
        ensure!(
            (10..=900).contains(&self.kcp_idle_timeout_secs),
            "KCP 空闲超时必须为 10 至 900 秒"
        );
        Ok(())
    }

    pub(super) fn quic_keepalive(self, server: bool) -> Option<Duration> {
        let fallback = if server {
            0
        } else {
            15.min(self.quic_idle_timeout_secs.saturating_sub(1))
        };
        let interval = self.quic_keepalive_secs.unwrap_or(fallback);
        (interval != 0).then(|| Duration::from_secs(u64::from(interval)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelayClientTuning {
    pub dial_timeout_ms: u32,
    pub pool_idle_ms: u16,
    pub pool_refill_ms: u16,
    pub yamux_max_streams: u8,
    pub transport: RelayTransportTuning,
}

impl Default for RelayClientTuning {
    fn default() -> Self {
        Self {
            dial_timeout_ms: 10_000,
            pool_idle_ms: 3_000,
            pool_refill_ms: 500,
            yamux_max_streams: MAX_STREAMS,
            transport: RelayTransportTuning::default(),
        }
    }
}

impl RelayClientTuning {
    pub fn validate(self) -> Result<()> {
        self.transport.validate()?;
        ensure!(
            (1..=MAX_STREAMS).contains(&self.yamux_max_streams),
            "Yamux 承载工作流数必须为 1 至 {MAX_STREAMS}"
        );
        ensure!(
            (100..=30_000).contains(&self.dial_timeout_ms),
            "中继拨号超时必须为 100 至 30000 毫秒"
        );
        ensure!(
            (1_000..=30_000).contains(&self.pool_idle_ms),
            "工作连接池空闲时间必须为 1000 至 30000 毫秒"
        );
        ensure!(
            (100..=10_000).contains(&self.pool_refill_ms)
                && self.pool_refill_ms < self.pool_idle_ms,
            "工作连接池补充间隔必须为 100 至 10000 毫秒，且小于空闲时间"
        );
        Ok(())
    }
}

pub fn tune_relay_tcp(tcp: &TcpStream, keepalive_secs: u16) {
    crate::tune_tcp(tcp);
    if keepalive_secs != 0 {
        let interval = Duration::from_secs(u64::from(keepalive_secs));
        let keepalive = TcpKeepalive::new().with_time(interval);
        if let Err(error) = SockRef::from(tcp).set_tcp_keepalive(&keepalive) {
            tracing::debug!(%error, "无法设置工作中继 TCP 保活");
        }
    }
}
