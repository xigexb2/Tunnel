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
    closing: AtomicBool,
    warm: Option<OwnedSemaphorePermit>,
    created: Instant,
}

impl Link {
    fn new(
        connection: Connection,
        source: &'static str,
        lease: lease::Guard,
        warm: Option<OwnedSemaphorePermit>,
    ) -> Arc<Self> {
        let link = Arc::new(Self {
            connection,
            source,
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
    fn usable(&self) -> bool {
        !self.task.is_finished()
            && !self.link.closing.load(Ordering::Acquire)
            && self.link.lease.check().is_ok()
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
    // 无直连时预热协商独占，补充备用路径时允许前台继续使用主路径。
    pub(crate) negotiation: RwLock<()>,
    pub(crate) recovery: Notify,
    activation: tokio::sync::Mutex<()>,
    sessions: Mutex<Vec<Session>>,
}

impl Pool {
    pub(crate) async fn open(&self, identity: &str) -> Option<Application> {
        let links: [Option<Arc<Link>>; MAX_PATHS] = self.with_sessions(|sessions| {
            let mut matching = sessions
                .iter()
                .filter(|session| session.identity == identity);
            std::array::from_fn(|_| matching.next().map(|session| session.link.clone()))
        });
        let budget = if links[1].is_some() {
            OPEN_BUDGET / 2
        } else {
            OPEN_BUDGET
        };
        // 在读取本地 TCP 之前切换，任何业务字节只会写入选中的一条路径。
        for (index, link) in links.into_iter().flatten().enumerate() {
            if let Ok(application) = Application::open(link, budget).await {
                if index != 0 {
                    self.with_sessions(|sessions| {
                        if let Some(index) = sessions
                            .iter()
                            .position(|session| Arc::ptr_eq(&session.link, &application.link))
                        {
                            sessions.rotate_left(index);
                            tracing::debug!(
                                candidate = application.link.source,
                                "XTCP 已切换备用直连"
                            );
                        }
                    });
                }
                return Some(application);
            }
        }
        None
    }

    /// 首条会话并发确认时复用现有路径，备用路径由后台补充。
    pub(crate) async fn insert(
        &self,
        direct: Direct,
        identity: String,
        config: Config,
    ) -> Result<Application> {
        self.insert_link(direct, &identity, config, None).await?;
        self.open(&identity).await.context("XTCP 复用业务流未建立")
    }

    pub(crate) fn path_count(&self, identity: &str) -> usize {
        self.with_sessions(|sessions| {
            sessions
                .iter()
                .filter(|session| session.identity == identity)
                .count()
        })
    }

    pub(crate) fn primary_source(&self, identity: &str) -> Option<&'static str> {
        self.with_sessions(|sessions| {
            sessions
                .iter()
                .find(|session| session.identity == identity)
                .map(|session| session.link.source)
        })
    }

    fn with_sessions<T>(&self, access: impl FnOnce(&mut Vec<Session>) -> T) -> T {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(Session::usable);
        access(&mut sessions)
    }

    pub(crate) async fn warm(
        &self,
        direct: Direct,
        identity: &str,
        config: Config,
        permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        self.insert_link(direct, identity, config, Some(permit))
            .await
    }

    async fn insert_link(
        &self,
        mut direct: Direct,
        identity: &str,
        config: Config,
        warm: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        let (connection, source) = direct.connection.take().context("缺少 XTCP 复用连接")?;
        let _activation = self.activation.lock().await;
        let limit = if warm.is_some() { MAX_PATHS } else { 1 };
        if self.path_count(identity) >= limit {
            return Ok(());
        }
        let replay = client_activate(&mut direct).await?;
        let link = Link::new(connection, source, direct.lease.guard(), warm);
        let task = tokio::spawn(run_client(direct, link.clone(), config, replay));
        self.with_sessions(|sessions| {
            sessions.retain(|session| session.identity == identity);
            sessions.push(Session {
                identity: identity.to_owned(),
                link,
                task,
            });
            tracing::debug!(paths = sessions.len(), "XTCP 可用直连路径已更新");
        });
        Ok(())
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
    async fn open(link: Arc<Link>, budget: Duration) -> Result<Self> {
        link.lease.check()?;
        let permit = link.slots.clone().try_acquire_owned()?;
        link.activity.touch();
        let (tx, rx) = timeout(budget, async {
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
