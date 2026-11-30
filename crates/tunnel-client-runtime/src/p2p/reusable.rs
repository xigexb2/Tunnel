//! 同一托管映射在网关授权有效期内可复用已认证的 QUIC 会话。

use super::{Direct, STREAM_ACTIVATE, STREAM_READY, bandwidth, report_queue, traffic};
use anyhow::{Context, Result, ensure};
use quinn::Connection;
use std::{
    net::SocketAddr,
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
    task::{JoinHandle, JoinSet},
    time::{Instant, interval, timeout},
};
use tunnel_device_identity::Config;
use tunnel_protocol::{Request, p2p::PATH_SELECTION_TIMEOUT};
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
    counters: traffic::Counts,
    slots: Arc<Semaphore>,
    activity: Activity,
    closing: AtomicBool,
}

impl Link {
    fn new(connection: Connection) -> Arc<Self> {
        let link = Arc::new(Self {
            connection,
            counters: traffic::Counts::default(),
            slots: Arc::new(Semaphore::new(usize::from(MAX_STREAMS))),
            activity: Activity::default(),
            closing: AtomicBool::new(false),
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
    session: tokio::sync::Mutex<Option<Session>>,
}

impl Pool {
    pub(crate) async fn open(&self, identity: &str) -> Option<Application> {
        let mut current = self.session.lock().await;
        if current.as_ref().is_some_and(|session| {
            session.identity != identity
                || session.task.is_finished()
                || session.link.connection.close_reason().is_some()
        }) {
            *current = None;
        }
        let link = current.as_ref()?.link.clone();
        drop(current);
        Application::open(link).await.ok()
    }

    /// 只对已确认直连的会话发布复用入口。并发协商若已创建另一条会话，保留原连接。
    pub(crate) async fn insert(
        &self,
        mut direct: Direct,
        identity: String,
        config: Config,
    ) -> Result<Application> {
        let connection = direct.connection.take().context("缺少 XTCP 复用连接")?;
        let mut current = self.session.lock().await;
        if let Some(session) = current.as_ref()
            && session.identity == identity
            && !session.task.is_finished()
            && session.link.connection.close_reason().is_none()
        {
            let link = session.link.clone();
            drop(current);
            return Application::open(link).await;
        }
        let replay = client_activate(&mut direct).await?;
        let link = Link::new(connection);
        let task = tokio::spawn(run_client(direct, link.clone(), config, replay));
        *current = Some(Session {
            identity,
            link: link.clone(),
            task,
        });
        drop(current);
        Application::open(link).await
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
        let permit = link.slots.clone().try_acquire_owned()?;
        link.activity.touch();
        let (tx, rx) = timeout(OPEN_BUDGET, async {
            let (mut tx, mut rx) = link.connection.open_bi().await?;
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
                &mut traffic::Meter::new(&mut tcp, &self.link.counters.down),
                &mut traffic::Meter::new(&mut self.stream, &self.link.counters.up),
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
        ensure!(
            direct.select_path && direct.replay,
            "XTCP 未确认复用会话的控制能力"
        );
        wire::send(&mut direct.control, &Request::P2pDirectSelected).await?;
        let replay = report_queue::grant(&mut direct.control).await?;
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
        expires,
        stream,
        ..
    } = direct;
    // 首条流只用于互相确认复用会话已建立，释放后不承载应用数据。
    drop(stream);
    tracing::info!(%access_id, "XTCP 已使用 QUIC 直连");
    let idle_result = tokio::select! {
        biased;
        _ = traffic::signal(&mut control, expires, Some(&link.counters)) => false,
        _ = link.connection.closed() => false,
        () = wait_idle(&link) => true,
    };
    if idle_result {
        // 提供端观察到明确的正常关闭码后提交独立末次样本。
        link.closing.store(true, Ordering::Release);
        link.connection.close(NORMAL_CLOSE.into(), b"idle");
        let counts = link.counters.snapshot();
        let queued = match replay {
            Some(until) => report_queue::persist(&config, access_id, until, counts).await,
            None => None,
        };
        if traffic::finish(&mut control, counts).await.is_ok() {
            report_queue::acknowledge(queued).await;
        }
    }
    endpoint.close(0_u8.into(), b"closed");
}

async fn wait_idle(link: &Link) {
    let mut check = interval(Duration::from_secs(1));
    loop {
        check.tick().await;
        if link.activity.idle()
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

pub(super) async fn provide(mut direct: Direct, target: SocketAddr) -> Result<()> {
    let connection = direct.connection.take().context("缺少 XTCP 复用连接")?;
    ensure!(
        timeout(OPEN_BUDGET, direct.stream.read_u8()).await?? == STREAM_ACTIVATE,
        "XTCP 复用会话未激活"
    );
    let Direct {
        access_id,
        endpoint,
        mut control,
        expires,
        stream,
        bandwidth,
        ..
    } = direct;
    drop(stream);
    tracing::info!(%access_id, "XTCP 已使用 QUIC 直连");
    let counters = Arc::new(traffic::Counts::default());
    let mut tasks = JoinSet::new();
    let normal = tokio::select! {
        biased;
        _ = traffic::signal(&mut control, expires, None) => false,
        result = accept_applications(&connection, target, counters.clone(), bandwidth, &mut tasks) => {
            matches!(result, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == NORMAL_CLOSE.into())
        },
    };
    tasks.shutdown().await;
    if normal {
        let _ = traffic::finish(&mut control, counters.snapshot()).await;
    }
    endpoint.close(0_u8.into(), b"closed");
    Ok(())
}

async fn accept_applications(
    connection: &Connection,
    target: SocketAddr,
    counters: Arc<traffic::Counts>,
    policy: Option<tunnel_protocol::p2p::BandwidthPolicy>,
    tasks: &mut JoinSet<Result<()>>,
) -> quinn::ConnectionError {
    loop {
        tokio::select! {
            biased;
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            streams = connection.accept_bi(), if tasks.len() < usize::from(MAX_STREAMS) => {
                let (mut tx, mut rx) = match streams {
                    Ok(streams) => streams,
                    Err(error) => return error,
                };
                let counters = counters.clone();
                let policy = policy.clone();
                tasks.spawn(async move {
                    let mut tcp = timeout(OPEN_BUDGET, async {
                        ensure!(rx.read_u8().await? == STREAM_APPLICATION, "复用业务流格式无效");
                        let tcp = TcpStream::connect(target).await?;
                        tx.write_all(&[STREAM_READY]).await?;
                        Ok::<_, anyhow::Error>(tcp)
                    }).await??;
                    wire::tune_tcp(&tcp);
                    let acknowledged = tx.stopped();
                    let mut stream = QuicStream::new(tx, rx);
                    bandwidth::bridge(
                        &mut traffic::Meter::new(&mut tcp, &counters.up),
                        &mut traffic::Meter::new(&mut stream, &counters.down),
                        policy,
                    ).await?;
                    let _ = timeout(OPEN_BUDGET, acknowledged).await??;
                    Ok(())
                });
            }
        }
    }
}
