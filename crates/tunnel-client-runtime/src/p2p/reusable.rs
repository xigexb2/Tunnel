//! 同一托管映射在网关授权有效期内可复用已认证的 QUIC 会话。

mod health;
mod pool;
mod provider;

use health::Health;
pub(crate) use pool::Pool;
pub(super) use provider::provide;

use super::{Direct, STREAM_ACTIVATE, STREAM_READY, lease, report_queue, traffic};
use anyhow::{Result, ensure};
use quinn::Connection;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, interval, timeout, timeout_at},
};
use tunnel_device_identity::Config;
use tunnel_protocol::{
    Request,
    p2p::{PATH_SELECTION_TIMEOUT, SESSION_SECONDS},
};
use tunnel_transport::{self as wire, QuicStream};

pub(super) const MAX_STREAMS: u8 = 16;
const STREAM_APPLICATION: u8 = 4;
const IDLE: Duration = Duration::from_secs(18);
const OPEN_BUDGET: Duration = Duration::from_secs(2);
const NORMAL_CLOSE: u8 = 7;
pub(crate) const MAX_PATHS: usize = 2;

#[derive(Default)]
struct Activity {
    touched: Mutex<Option<Instant>>,
}

impl Activity {
    fn touch(&self) {
        *self
            .touched
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(Instant::now());
    }

    fn idle(&self) -> bool {
        self.touched
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some_and(|instant| instant.elapsed() >= IDLE)
    }
}

struct Link {
    connection: Connection,
    source: &'static str,
    lease: lease::Guard,
    counters: traffic::Counts,
    slots: Arc<Semaphore>,
    activity: Activity,
    health: Health,
    closing: AtomicBool,
    keep_warm: bool,
    created: Instant,
}

impl Link {
    fn new(
        connection: Connection,
        source: &'static str,
        lease: lease::Guard,
        keep_warm: bool,
    ) -> Arc<Self> {
        let link = Arc::new(Self {
            connection,
            source,
            lease,
            counters: traffic::Counts::default(),
            slots: Arc::new(Semaphore::new(usize::from(MAX_STREAMS))),
            activity: Activity::default(),
            health: Health::default(),
            closing: AtomicBool::new(false),
            keep_warm,
            created: Instant::now(),
        });
        link.activity.touch();
        link
    }
}

/// 未收到提供端就绪确认前可以安全尝试中继，应用字节仍在本地套接字。
pub(crate) struct Application {
    link: Arc<Link>,
    stream: QuicStream,
    acknowledged: super::StreamAcknowledged,
    _permit: OwnedSemaphorePermit,
}

impl Application {
    async fn open(link: Arc<Link>, deadline: Instant) -> Result<Self> {
        link.lease.check()?;
        let permit = link.slots.clone().try_acquire_owned()?;
        link.activity.touch();
        let (mut tx, mut rx) = timeout_at(deadline, link.connection.open_bi()).await??;
        let ready = timeout_at(deadline, async {
            link.lease.check()?;
            tx.write_all(&[STREAM_APPLICATION]).await?;
            ensure!(
                rx.read_u8().await? == STREAM_READY,
                "复用提供端未确认目标就绪"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap_or_else(|error| Err(error.into()));
        if let Err(error) = ready {
            // 放弃选路时停止重发开流请求，避免恢复后又拨号到目标服务。
            let _ = tx.reset(0_u8.into());
            return Err(error);
        }
        Ok(Self {
            link,
            acknowledged: Box::pin(tx.stopped()),
            stream: QuicStream::new(tx, rx),
            _permit: permit,
        })
    }

    pub(crate) async fn bridge(mut self, mut tcp: TcpStream) -> Result<()> {
        let result = async {
            copy_bidirectional(
                &mut traffic::Meter::new(
                    &mut self.link.lease.wrap(&mut tcp),
                    &self.link.counters.down,
                ),
                &mut traffic::Meter::new(
                    &mut self.link.lease.wrap(&mut self.stream),
                    &self.link.counters.up,
                ),
            )
            .await?;
            let _ = timeout(OPEN_BUDGET, &mut self.acknowledged).await??;
            Ok(())
        }
        .await;
        self.link.activity.touch();
        result
    }
}

async fn client_activate(direct: &mut Direct) -> Result<Option<i64>> {
    timeout(PATH_SELECTION_TIMEOUT, async {
        direct.lease.guard().check()?;
        ensure!(
            direct.select_path && direct.replay,
            "XTCP 未确认复用会话的控制能力"
        );
        wire::send(&mut direct.control, &Request::P2pDirectSelected).await?;
        let replay = report_queue::grant(&mut direct.control).await?;
        direct.lease.guard().check()?;
        direct.stream.write_u8(STREAM_ACTIVATE).await?;
        direct.stream.shutdown().await?;
        Ok(replay)
    })
    .await?
}

async fn run_client(direct: Direct, link: Arc<Link>, config: Config, replay: Option<i64>) {
    let Direct {
        access_id,
        endpoint,
        mut control,
        mut lease,
        stream,
        ..
    } = direct;
    // 首条流只用于互相确认复用会话已建立，释放后不承载应用数据。
    drop(stream);
    tracing::info!(%access_id, "XTCP 已使用 QUIC 直连");
    let local_report = replay.map(|until| {
        super::reporting::Context::visitor(
            &config,
            access_id,
            until,
            control.p2p_traffic_checkpoint(),
        )
    });
    let idle_result = tokio::select! {
        biased;
        _ = traffic::signal(&mut control, &mut lease, Some(&link.counters), None) => false,
        _ = link.connection.closed() => false,
        () = wait_idle(&link) => true,
        () = super::reporting::checkpoint(local_report.as_ref(), &link.counters) => unreachable!(),
    };
    link.closing.store(true, Ordering::Release);
    if idle_result {
        // 提供端观察到明确的正常关闭码后提交独立末次样本。
        link.connection.close(NORMAL_CLOSE.into(), b"idle");
    } else {
        link.connection.close(0_u8.into(), b"closed");
    }
    let counts = link.counters.snapshot();
    let queued = super::reporting::persist(local_report.as_ref(), counts, idle_result).await;
    if idle_result && traffic::finish(&mut control, counts).await.is_ok() {
        report_queue::acknowledge(queued).await;
    }
    endpoint.close(0_u8.into(), b"closed");
}

async fn wait_idle(link: &Link) {
    let mut check = interval(Duration::from_secs(1));
    loop {
        check.tick().await;
        let age_limit = Duration::from_secs((SESSION_SECONDS - 30) as u64);
        let may_close = if link.keep_warm {
            link.created.elapsed() >= age_limit
        } else {
            link.activity.idle()
        };
        if may_close
            && let Ok(_reserved) = link
                .slots
                .clone()
                .try_acquire_many_owned(u32::from(MAX_STREAMS))
        {
            link.slots.close();
            return;
        }
    }
}
