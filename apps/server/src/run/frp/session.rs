//! 维护 FRP 控制会话、工作连接池和同 run_id 的接替顺序。

use super::{
    BoxStream, TransportOrigin, WRITE_TIMEOUT,
    auth::{Authenticator, Identity},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex, mpsc, oneshot},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tunnel_frp::{FrpCodec, Message, ReqWorkConn, StartWorkConn, WireProtocol};

const MAX_POOL_COUNT: i32 = 64;
const WORK_QUEUE_RESERVE: usize = 10;
const MAX_WORK_WAITERS: usize = 256;
const WORK_TIMEOUT: Duration = Duration::from_secs(15);

type WorkConnection = FrpCodec<BoxStream>;

#[derive(Default)]
struct WorkPool {
    idle: VecDeque<WorkConnection>,
    waiters: VecDeque<oneshot::Sender<WorkConnection>>,
}

#[derive(Default)]
pub(super) struct Registry(Mutex<HashMap<String, Arc<FrpSession>>>);

impl Registry {
    pub(super) async fn replace(
        &self,
        run_id: &str,
        session: Arc<FrpSession>,
    ) -> Result<Option<Arc<FrpSession>>> {
        let mut sessions = self.0.lock().await;
        ensure!(!session.identity.is_revoked(), "FRP 客户端已被撤销");
        ensure!(
            !sessions
                .values()
                .any(|current| current.origin.same_carrier(&session.origin)),
            "同一 FRP 传输连接只能登录一次"
        );
        if !session.client_id.is_empty() {
            let duplicate = sessions.iter().any(|(registered_run, current)| {
                let client_id = if current.client_id.is_empty() {
                    registered_run
                } else {
                    &current.client_id
                };
                registered_run != run_id
                    && (session.managed_id().is_some() || current.user == session.user)
                    && client_id == &session.client_id
            });
            ensure!(!duplicate, "FRP client_id 已在线");
        }
        if let Some(previous) = sessions.get(run_id) {
            ensure!(
                session.identity.can_replace(&previous.identity),
                "FRP run_id 已由其他登录主体使用"
            );
            previous.cancel();
        }
        Ok(sessions.insert(run_id.to_owned(), session))
    }

    pub(super) async fn finish(&self, run_id: &str, session: &Arc<FrpSession>) {
        let mut sessions = self.0.lock().await;
        if sessions
            .get(run_id)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            sessions.remove(run_id);
        }
        session.finished.cancel();
    }

    pub(super) async fn register_work(
        &self,
        run_id: &str,
        origin: &TransportOrigin,
        protocol: WireProtocol,
        authentication: Option<(&Authenticator, i64, &str)>,
        work: &mut Option<WorkConnection>,
    ) -> Result<()> {
        let session = self.visitor(run_id, origin, protocol).await?;
        if let Some((auth, timestamp, proof)) = authentication {
            session.identity.verify_scope(auth, timestamp, proof)?;
        }
        session.register_work(work).await
    }

    pub(super) async fn visitor(
        &self,
        run_id: &str,
        origin: &TransportOrigin,
        protocol: WireProtocol,
    ) -> Result<Arc<FrpSession>> {
        let sessions = self.0.lock().await;
        Ok(Self::admit_stream(&sessions, run_id, origin, protocol)?.clone())
    }

    fn admit_stream<'a>(
        sessions: &'a HashMap<String, Arc<FrpSession>>,
        run_id: &str,
        origin: &TransportOrigin,
        protocol: WireProtocol,
    ) -> Result<&'a Arc<FrpSession>> {
        let session = sessions.get(run_id).context("FRP 控制连接不存在")?;
        ensure!(
            session.managed_id().is_some() || origin.cert_trusted_for_legacy,
            "FRP 子连接未获旧入口授权"
        );
        ensure!(
            session.protocol == protocol,
            "FRP 子连接与控制协议版本不一致"
        );
        ensure!(
            session.origin.owns_work(origin),
            "FRP 子连接与控制连接来源不一致"
        );
        ensure!(
            session.active.load(Ordering::Acquire)
                && !session.cancelled.is_cancelled()
                && !session.identity.is_revoked(),
            "FRP 控制连接未运行"
        );
        Ok(session)
    }
}

pub(super) struct FrpSession {
    pub(super) origin: TransportOrigin,
    pub(super) identity: Identity,
    protocol: WireProtocol,
    udp_binary: bool,
    user: String,
    client_id: String,
    pool_count: usize,
    commands: mpsc::Sender<Message>,
    work: Mutex<WorkPool>,
    active: AtomicBool,
    cancelled: CancellationToken,
    pub(super) finished: CancellationToken,
}

pub(super) struct SessionParams {
    pub(super) origin: TransportOrigin,
    pub(super) identity: Identity,
    pub(super) protocol: WireProtocol,
    pub(super) udp_binary: bool,
    pub(super) user: String,
    pub(super) client_id: String,
    pub(super) pool_count: i32,
}

impl FrpSession {
    pub(super) fn new(params: SessionParams, commands: mpsc::Sender<Message>) -> Self {
        Self {
            origin: params.origin,
            identity: params.identity,
            protocol: params.protocol,
            udp_binary: params.udp_binary,
            user: params.user,
            client_id: params.client_id,
            pool_count: params.pool_count.clamp(0, MAX_POOL_COUNT) as usize,
            commands,
            work: Mutex::default(),
            active: AtomicBool::new(false),
            cancelled: CancellationToken::new(),
            finished: CancellationToken::new(),
        }
    }

    pub(super) async fn send(&self, message: Message) -> Result<()> {
        self.commands
            .send(message)
            .await
            .context("FRP 控制连接已关闭")
    }

    pub(super) fn token(&self) -> &str {
        self.identity.token()
    }

    /// 托管的客户端 UUID 可用于在线状态和运行代理的归属。
    pub(super) fn managed_id(&self) -> Option<&str> {
        self.identity.device()
    }

    pub(super) fn user(&self) -> &str {
        self.identity.user(&self.user)
    }

    /// 托管客户端使用已验证的账号，无权用旧入口自报的账号代入访问名单。
    pub(super) fn permits_visitor(&self, visitor: &Self, users: &[String]) -> bool {
        if users.iter().any(|user| user == "*") {
            return true;
        }
        if self.managed_id().is_some() && visitor.managed_id().is_none() {
            return false;
        }
        if users.is_empty() {
            return self.user() == visitor.user();
        }
        users.iter().any(|user| user == visitor.user())
    }

    pub(super) fn udp_binary(&self) -> bool {
        self.udp_binary
    }

    pub(super) fn cancellation(&self) -> &CancellationToken {
        &self.cancelled
    }

    pub(super) fn cancel(&self) {
        self.cancelled.cancel();
        if let Some(carrier) = &self.origin.carrier {
            carrier.cancel();
        }
    }

    pub(super) async fn clear_work(&self) {
        *self.work.lock().await = WorkPool::default();
    }

    pub(super) fn activate(&self) -> Result<()> {
        ensure!(!self.identity.is_revoked(), "FRP 客户端已被撤销");
        ensure!(!self.cancelled.is_cancelled(), "FRP 控制连接已被接替");
        self.active.store(true, Ordering::Release);
        for _ in 0..self.pool_count {
            self.commands
                .try_send(Message::ReqWorkConn(ReqWorkConn {}))?;
        }
        Ok(())
    }

    async fn register_work(&self, work: &mut Option<WorkConnection>) -> Result<()> {
        let mut pool = self.work.lock().await;
        ensure!(
            self.active.load(Ordering::Acquire)
                && !self.cancelled.is_cancelled()
                && !self.identity.is_revoked(),
            "FRP 控制连接未运行"
        );
        // 先交给正在等待的访问，突发连接不会挤占小容量的预建队列。
        while let Some(waiter) = pool.waiters.pop_front() {
            match waiter.send(work.take().context("FRP 工作连接缺失")?) {
                Ok(()) => return Ok(()),
                Err(connection) => *work = Some(connection),
            }
        }
        ensure!(
            pool.idle.len() < self.pool_count + WORK_QUEUE_RESERVE,
            "FRP 工作连接队列已满"
        );
        pool.idle
            .push_back(work.take().context("FRP 工作连接缺失")?);
        Ok(())
    }

    async fn request_work(&self) -> Result<WorkConnection> {
        let waiter = {
            let mut pool = self.work.lock().await;
            if let Some(work) = pool.idle.pop_front() {
                self.refill();
                return Ok(work);
            }
            if pool.waiters.len() >= MAX_WORK_WAITERS {
                pool.waiters.retain(|waiter| !waiter.is_closed());
            }
            ensure!(
                pool.waiters.len() < MAX_WORK_WAITERS,
                "FRP 工作连接等待队列已满"
            );
            let (sender, receiver) = oneshot::channel();
            pool.waiters.push_back(sender);
            receiver
        };
        self.send(Message::ReqWorkConn(ReqWorkConn {})).await?;
        let work = waiter.await.context("FRP 控制连接已关闭")?;
        self.refill();
        Ok(work)
    }

    fn refill(&self) {
        if self.pool_count != 0 {
            let _ = self.commands.try_send(Message::ReqWorkConn(ReqWorkConn {}));
        }
    }

    pub(super) async fn start_work(
        &self,
        proxy: &str,
        src: Option<SocketAddr>,
        dst: Option<SocketAddr>,
    ) -> Result<(BoxStream, WireProtocol)> {
        tokio::select! {
            biased;
            _ = self.identity.revoked() => bail!("FRP 客户端已被撤销"),
            _ = self.cancelled.cancelled() => bail!("FRP 控制连接已关闭"),
            result = self.start_work_inner(proxy, src, dst) => result,
        }
    }

    async fn start_work_inner(
        &self,
        proxy: &str,
        src: Option<SocketAddr>,
        dst: Option<SocketAddr>,
    ) -> Result<(BoxStream, WireProtocol)> {
        let mut work = timeout(WORK_TIMEOUT, self.request_work())
            .await
            .context("等待 FRP 工作连接超时")??;
        let start = StartWorkConn {
            proxy_name: proxy.to_owned(),
            src_addr: src.map(|addr| addr.ip().to_string()).unwrap_or_default(),
            dst_addr: dst.map(|addr| addr.ip().to_string()).unwrap_or_default(),
            src_port: src.map(|addr| addr.port()).unwrap_or_default(),
            dst_port: dst.map(|addr| addr.port()).unwrap_or_default(),
            error: String::new(),
        };
        timeout(
            WRITE_TIMEOUT,
            work.write_message(&Message::StartWorkConn(start)),
        )
        .await
        .context("FRP 工作连接启动超时")??;
        Ok((work.into_inner(), self.protocol))
    }
}
