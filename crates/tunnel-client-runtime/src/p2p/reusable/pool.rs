//! 选择并复用本映射的有界 QUIC 直连路径。

use super::{Application, Direct, Link, MAX_PATHS, OPEN_BUDGET, client_activate, run_client};
use anyhow::{Context, Result};
use std::{
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};
use tokio::{
    sync::{Notify, RwLock},
    task::JoinHandle,
    time::{Instant, error::Elapsed},
};
use tunnel_device_identity::Config;

const MIN_PRIMARY_BUDGET: Duration = Duration::from_millis(250);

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
    pub(crate) async fn open(&self, identity: &str, deadline: Instant) -> Option<Application> {
        let links: [Option<Arc<Link>>; MAX_PATHS] = self.with_sessions(|sessions| {
            let mut matching = sessions
                .iter()
                .filter(|session| session.identity == identity);
            std::array::from_fn(|_| matching.next().map(|session| session.link.clone()))
        });
        let [primary, standby] = links;
        let primary = primary?;
        let started = Instant::now();
        let deadline = deadline.min(started + OPEN_BUDGET);
        let available = deadline.checked_duration_since(started)?;
        let budget = if standby.is_some() {
            // 给重传和目标连接留出余量，同时为备用保留至少一半预算。
            (primary.connection.rtt() * 4)
                .clamp(MIN_PRIMARY_BUDGET, OPEN_BUDGET / 2)
                .min(available / 2)
        } else {
            available
        };
        // 先完成开流确认，再读取本地 TCP。
        let promote = match Application::open(primary.clone(), started + budget).await {
            Ok(application) => {
                primary.health.ready();
                return Some(application);
            }
            Err(error) => error.is::<Elapsed>() && primary.health.timed_out(started),
        };
        let standby = standby?;
        if Instant::now() >= deadline {
            return None;
        }
        let application = Application::open(standby.clone(), deadline).await.ok()?;
        standby.health.ready();
        if promote {
            self.with_sessions(|sessions| {
                if let [current, alternative] = sessions.as_mut_slice()
                    && Arc::ptr_eq(&current.link, &primary)
                    && Arc::ptr_eq(&alternative.link, &standby)
                    && !primary.health.recovered_since(started)
                {
                    sessions.swap(0, 1);
                    tracing::debug!(candidate = standby.source, "XTCP 已提升备用直连");
                }
            });
        }
        Some(application)
    }

    /// 首条会话并发确认时复用现有路径，备用路径由后台补充。
    pub(crate) async fn insert(
        &self,
        direct: Direct,
        identity: String,
        config: Config,
        deadline: Instant,
    ) -> Result<Application> {
        self.insert_link(direct, &identity, config, false).await?;
        self.open(&identity, deadline)
            .await
            .context("XTCP 复用业务流未建立")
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

    pub(crate) async fn warm(&self, direct: Direct, identity: &str, config: Config) -> Result<()> {
        self.insert_link(direct, identity, config, true).await
    }

    async fn insert_link(
        &self,
        mut direct: Direct,
        identity: &str,
        config: Config,
        keep_warm: bool,
    ) -> Result<()> {
        let (connection, source) = direct.connection.take().context("缺少 XTCP 复用连接")?;
        let _activation = self.activation.lock().await;
        let limit = if keep_warm { MAX_PATHS } else { 1 };
        if self.path_count(identity) >= limit {
            return Ok(());
        }
        let replay = client_activate(&mut direct).await?;
        let link = Link::new(connection, source, direct.lease.guard(), keep_warm);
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
