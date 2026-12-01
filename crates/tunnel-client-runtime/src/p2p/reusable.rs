//! 同一托管映射在网关授权有效期内可复用已认证的 QUIC 会话。

mod provider;

pub(super) use provider::provide;

use super::{Direct, STREAM_ACTIVATE, STREAM_READY, lease, report_queue, traffic};
use anyhow::{Context, Result, ensure};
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
    sync::{Notify, OwnedSemaphorePermit, RwLock, Semaphore},
    task::JoinHandle,
    time::{Instant, interval, timeout},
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
    lease: lease::Guard,
    counters: traffic::Counts,
    slots: Arc<Semaphore>,
    activity: Activity,
    closing: AtomicBool,
    warm: Option<OwnedSemaphorePermit>,
    created: Instant,
}

impl Link {
    fn new(
        connection: Connection,
        lease: lease::Guard,
        warm: Option<OwnedSemaphorePermit>,
    ) -> Arc<Self> {
        let link = Arc::new(Self {
            connection,
            lease,
            counters: traffic::Counts::default(),
            slots: Arc::new(Semaphore::new(usize::from(MAX_STREAMS))),
            activity: Activity::default(),
            closing: AtomicBool::new(false),
            warm,
            created: Instant::now(),
        });
        link.activity.touch();
        link
    }
}

struct Session {
    identity: String,
    link: Arc<Link>,
    task: JoinHandle<()>,
}

impl Session {
    fn usable(&self, identity: &str) -> bool {
        self.identity == identity
            && !self.task.is_finished()
            && self.link.connection.close_reason().is_none()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.link.closing.load(Ordering::Acquire) {
            self.link.connection.close(0_u8.into(), b"revoked");
            self.task.abort();
        }
    }
}

#[derive(Default)]
pub(crate) struct Pool {
    // 预热协商独占，前台按需协商可并行。
    pub(crate) negotiation: RwLock<()>,
    pub(crate) recovery: Notify,
    session: tokio::sync::Mutex<Option<Session>>,
}

impl Pool {
    pub(crate) async fn open(&self, identity: &str) -> Option<Application> {
        let mut current = self.session.lock().await;
        if current
            .as_ref()
            .is_some_and(|session| !session.usable(identity))
        {
            *current = None;
        }
        let link = current.as_ref()?.link.clone();
        drop(current);
        Application::open(link).await.ok()
    }

    /// 只对已确认直连的会话发布复用入口。并发协商若已创建另一条会话，保留原连接。
    pub(crate) async fn insert(
        &self,
        direct: Direct,
        identity: String,
        config: Config,
    ) -> Result<Application> {
        Application::open(self.insert_link(direct, identity, config, None).await?).await
    }

    pub(crate) async fn contains(&self, identity: &str) -> bool {
        let mut current = self.session.lock().await;
        if let Some(session) = current.as_ref()
            && session.usable(identity)
        {
            return true;
        }
        *current = None;
        false
    }

    pub(crate) async fn warm(
        &self,
        direct: Direct,
        identity: String,
        config: Config,
        permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        self.insert_link(direct, identity, config, Some(permit))
            .await?;
        Ok(())
    }

    async fn insert_link(
        &self,
        mut direct: Direct,
        identity: String,
        config: Config,
        warm: Option<OwnedSemaphorePermit>,
    ) -> Result<Arc<Link>> {
        let connection = direct.connection.take().context("缺少 XTCP 复用连接")?;
        let mut current = self.session.lock().await;
        if let Some(session) = current.as_ref()
            && session.usable(&identity)
        {
            return Ok(session.link.clone());
        }
        let replay = client_activate(&mut direct).await?;
        let link = Link::new(connection, direct.lease.guard(), warm);
        let task = tokio::spawn(run_client(direct, link.clone(), config, replay));
        *current = Some(Session {
            identity,
            link: link.clone(),
            task,
        });
        Ok(link)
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
    async fn open(link: Arc<Link>) -> Result<Self> {
        link.lease.check()?;
        let permit = link.slots.clone().try_acquire_owned()?;
        link.activity.touch();
        let (tx, rx) = timeout(OPEN_BUDGET, async {
            let (mut tx, mut rx) = link.connection.open_bi().await?;
            link.lease.check()?;
            tx.write_all(&[STREAM_APPLICATION]).await?;
            ensure!(
                rx.read_u8().await? == STREAM_READY,
                "复用提供端未确认目标就绪"
            );
            Ok::<_, anyhow::Error>((tx, rx))
        })
        .await??;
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
        _ = traffic::signal(&mut control, &mut lease, Some(&link.counters)) => false,
        _ = link.connection.closed() => false,
        () = wait_idle(&link) => true,
        () = super::reporting::checkpoint(local_report.as_ref(), &link.counters) => unreachable!(),
    };
    if idle_result {
        // 提供端观察到明确的正常关闭码后提交独立末次样本。
        link.closing.store(true, Ordering::Release);
        link.connection.close(NORMAL_CLOSE.into(), b"idle");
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
        let may_close = if link.warm.is_some() {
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
