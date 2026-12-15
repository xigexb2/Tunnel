//! 两端分别采集成功写入对侧的应用字节，提供端的末次样本用于核对。

use super::{bandwidth::LinkRate, lease::LeaseState};
use anyhow::{Context, Result, bail, ensure};
use std::{
    io,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context as PollContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, MissedTickBehavior, interval, interval_at, sleep_until, timeout},
};
use tunnel_protocol::{Request, Response, p2p::TRAFFIC_INTERVAL};
use tunnel_transport::{self as wire, Socket};

const CLOCK_CHECK: Duration = Duration::from_millis(250);

/// 只有对端确认全部数据和 FIN 才算完整发送。对端提前停止读取时也会唤醒等待者。
pub(super) async fn confirm_delivery(
    stopped: impl Future<Output = Result<Option<quinn::VarInt>, quinn::StoppedError>>,
) -> Result<()> {
    let stop_code = timeout(Duration::from_secs(2), stopped)
        .await
        .context("等待 XTCP 发送确认超时")??;
    ensure!(stop_code.is_none(), "XTCP 对端提前停止接收数据");
    Ok(())
}

#[derive(Default)]
pub(super) struct Counts {
    pub(super) up: AtomicU64,
    pub(super) down: AtomicU64,
}

impl Counts {
    pub(super) fn snapshot(&self) -> (u64, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        )
    }
}

pub(super) struct Meter<'a, T> {
    stream: &'a mut T,
    written: &'a AtomicU64,
}

impl<'a, T> Meter<'a, T> {
    pub(super) fn new(stream: &'a mut T, written: &'a AtomicU64) -> Self {
        Self { stream, written }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Meter<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buffer)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Meter<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.stream).poll_write(cx, buffer);
        if let Poll::Ready(Ok(len)) = result {
            self.written.fetch_add(len as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

pub(super) async fn signal(
    control: &mut Socket,
    lease: &mut LeaseState,
    counters: Option<&Counts>,
    link: Option<&LinkRate>,
) -> Result<()> {
    let guard = lease.guard();
    let mut wall_clock = interval(CLOCK_CHECK);
    let mut sample = interval_at(Instant::now() + TRAFFIC_INTERVAL, TRAFFIC_INTERVAL);
    sample.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last = (0, 0);
    let mut applied = 0_u64;
    loop {
        tokio::select! {
            biased;
            _ = sleep_until(guard.deadline()) => bail!("XTCP 直连租约已过期"),
            _ = wall_clock.tick() => {
                guard.check()?;
            }
            message = wire::control_value(control) => {
                match message? {
                    Some(Response::P2pLinkBandwidth { sequence, limits }) => {
                        guard.check()?;
                        let link = link.context("仅 XTCP 提供端可接收链路限速")?;
                        ensure!(applied.checked_add(1) == Some(sequence), "XTCP 链路限速序号无效");
                        link.replace(limits);
                        applied = sequence;
                        timeout(Duration::from_secs(1), wire::send(
                            control, &Request::P2pLinkBandwidthApplied { sequence }
                        )).await??;
                    }
                    message => lease.update(message)?,
                }
            }
            _ = sample.tick(), if counters.is_some() => {
                let current = counters.map_or(last, Counts::snapshot);
                if current != last {
                    timeout(Duration::from_secs(1), submit(control, current, false)).await??;
                    last = current;
                }
            }
        }
    }
}

pub(super) async fn finish(control: &mut Socket, counts: (u64, u64)) -> Result<()> {
    timeout(Duration::from_secs(3), async {
        submit(control, counts, true).await?;
        loop {
            match wire::control_value(control).await? {
                Some(Response::P2pSignedLease { .. }) => (),
                Some(Response::P2pLinkBandwidth { .. }) => (),
                Some(Response::P2pTrafficRecorded) => return Ok(()),
                _ => bail!("服务端未确认 XTCP 流量入库"),
            }
        }
    })
    .await
    .context("XTCP 末次流量确认超时")?
}

async fn submit(
    control: &mut Socket,
    (bytes_up, bytes_down): (u64, u64),
    final_sample: bool,
) -> Result<()> {
    wire::send(
        control,
        &Request::P2pTraffic {
            bytes_up,
            bytes_down,
            final_sample,
        },
    )
    .await
}
