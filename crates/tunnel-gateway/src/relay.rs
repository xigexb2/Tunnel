//! 双向数据转发和按账号计量。

use anyhow::{Result, bail};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::time::{Instant, sleep, timeout};
use tunnel_pki as pki;
use tunnel_protocol::frame::Frame;
use tunnel_session::{ActiveLink, RouteQuota, Traffic};
use tunnel_storage::{Database, QuotaDirection};
use tunnel_transport::{
    self as wire, Socket,
    bandwidth::{ConnectionBandwidth, ConnectionBucket},
};

const UDP_IDLE: Duration = Duration::from_secs(60);
const TCP_IDLE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Tcp,
    UdpSession,
}

pub(super) struct Activity {
    started: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    pub(super) fn new() -> Self {
        Self {
            started: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    pub(super) fn mark(&self) {
        self.last_ms.fetch_max(self.elapsed_ms(), Ordering::Relaxed);
    }

    fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub(super) async fn idle(&self) {
        self.idle_at_least(UDP_IDLE).await;
    }

    pub(super) async fn idle_at_least(&self, requested: Duration) {
        self.idle_after(UDP_IDLE.max(requested)).await;
    }

    /// 直连目标没有设备中继的最小空闲窗口，按显式配置计算双向空闲时间。
    pub(super) async fn idle_after(&self, window: Duration) {
        let mut delay = window;
        loop {
            sleep(delay).await;
            let elapsed = self.elapsed_ms();
            let idle =
                Duration::from_millis(elapsed.saturating_sub(self.last_ms.load(Ordering::Relaxed)));
            delay = window.saturating_sub(idle);
            if delay.is_zero() {
                return;
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct FlowMetrics<'a> {
    pub account: &'a Traffic,
    pub route: &'a Traffic,
    attribution: &'a Traffic,
    link: Option<&'a ActiveLink>,
}

#[derive(Clone, Copy)]
pub(super) struct FlowQuota<'a> {
    quota: Option<&'a RouteQuota>,
    db: &'a Database,
}

#[derive(Clone, Copy)]
struct RelayFlow<'a> {
    metrics: FlowMetrics<'a>,
    quota: FlowQuota<'a>,
}

impl<'a> FlowQuota<'a> {
    pub(super) fn new(quota: Option<&'a RouteQuota>, db: &'a Database) -> Self {
        Self { quota, db }
    }

    pub(super) async fn take(self, bytes: usize, upload: bool) -> Result<()> {
        if let Some(quota) = self.quota {
            let direction = if upload {
                QuotaDirection::Ingress
            } else {
                QuotaDirection::Egress
            };
            quota.take(self.db, direction, bytes).await?;
        }
        Ok(())
    }
}

impl<'a> FlowMetrics<'a> {
    pub(super) fn new(account: &'a Traffic, route: &'a Traffic, attribution: &'a Traffic) -> Self {
        Self {
            account,
            route,
            attribution,
            link: None,
        }
    }

    /// 将成功转发的业务量同步计入当前链路
    pub(super) fn with_link(mut self, link: Option<&'a ActiveLink>) -> Self {
        self.link = link;
        self
    }

    pub(super) fn record(self, len: usize, udp: bool, upload: bool) {
        if let Some(link) = self.link {
            link.record_with_kind(len, upload, udp);
        }
        for traffic in [self.account, self.route, self.attribution] {
            let (bytes, datagrams) = if upload {
                (&traffic.bytes_up, &traffic.datagrams_up)
            } else {
                (&traffic.bytes_down, &traffic.datagrams_down)
            };
            bytes.fetch_add(len as u64, Ordering::Relaxed);
            if udp {
                datagrams.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub(super) fn lifetime(expires: i64) -> Duration {
    Duration::from_secs(expires.saturating_sub(pki::now()).clamp(0, 3600) as u64)
}

pub(super) async fn relay(
    metrics: FlowMetrics<'_>,
    quota: FlowQuota<'_>,
    visitor: Socket,
    provider: Socket,
    mode: Mode,
    expires: i64,
    bandwidth: ConnectionBandwidth<'_>,
) -> Result<()> {
    let (mut visitor_out, mut visitor_in) = wire::split(visitor);
    let (mut provider_out, mut provider_in) = wire::split(provider);
    let _active = metrics.route.track_session();
    let _udp_session = (mode != Mode::Tcp).then(|| metrics.account.track_udp());
    let activity = Activity::new();
    let flow = RelayFlow { metrics, quota };
    let upload = pump(
        &mut visitor_in,
        &mut provider_out,
        mode,
        &activity,
        flow,
        true,
        bandwidth.ingress,
    );
    let download = pump(
        &mut provider_in,
        &mut visitor_out,
        mode,
        &activity,
        flow,
        false,
        bandwidth.egress,
    );
    timeout(lifetime(expires), async {
        match mode {
            // TCP 两端共享空闲计时，单向传输期间继续保留连接。
            Mode::Tcp => tokio::select! {
                result = async { tokio::try_join!(upload, download).map(|_| ()) } => result,
                _ = activity.idle_at_least(TCP_IDLE) => Ok(()),
            },
            Mode::UdpSession => tokio::select! {
                result = upload => result,
                result = download => result,
                _ = activity.idle() => Ok(()),
            },
        }
    })
    .await??;
    Ok(())
}

async fn pump(
    input: &mut wire::In,
    output: &mut wire::Out,
    mode: Mode,
    activity: &Activity,
    flow: RelayFlow<'_>,
    upload: bool,
    mut bandwidth: ConnectionBucket<'_>,
) -> Result<()> {
    loop {
        let raw = wire::read_data(input).await?;
        let Some(raw) = raw else {
            if mode != Mode::Tcp {
                return Ok(());
            }
            bail!("收到未半关闭的连接终止");
        };
        let frame = Frame::decode(&raw)?;
        let len = match (mode, frame) {
            (Mode::Tcp, Frame::Tcp(bytes)) | (Mode::UdpSession, Frame::Datagram(bytes)) => {
                bytes.len()
            }
            (Mode::Tcp, Frame::HalfClose) => {
                wire::write_data(output, raw).await?;
                activity.mark();
                return Ok(());
            }
            _ => bail!("数据帧与映射类型不匹配"),
        };
        match mode {
            Mode::Tcp => bandwidth.acquire(len as u64).await?,
            Mode::UdpSession if !bandwidth.try_acquire(len as u64) => continue,
            _ => {}
        }
        flow.quota.take(len, upload).await?;
        wire::write_data(output, raw).await?;
        flow.metrics.record(len, mode != Mode::Tcp, upload);
        activity.mark();
    }
}
