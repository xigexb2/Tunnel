//! HTTPS 与 HTTP/3 共享候选验证，并记录监听器实际应用代次。

use super::{Generation, PublicIdentitySource, parse};
use anyhow::{Context, Result};
use serde::Serialize;
use std::{
    sync::{Arc, Mutex as StatusLock},
    time::Duration,
};
use tokio::{
    sync::{Mutex, watch},
    time::{MissedTickBehavior, interval, timeout},
};

const RELOAD_PERIOD: Duration = Duration::from_secs(5);
const LOAD_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateReloadError {
    Stale,
    Busy,
    Read,
    Invalid,
}

impl CertificateReloadError {
    const fn code(self) -> &'static str {
        match self {
            Self::Stale => "generation_changed",
            Self::Busy => "reload_busy",
            Self::Read => "source_unavailable",
            Self::Invalid => "candidate_invalid",
        }
    }
}

#[derive(Serialize)]
pub struct CertificateSnapshot {
    pub generation: Option<String>,
    pub expires_at: Option<i64>,
    pub loaded_at: Option<i64>,
    pub https_generation: Option<String>,
    pub http3_generation: Option<String>,
    pub last_error: Option<&'static str>,
}

pub struct PublicCertificates {
    source: PublicIdentitySource,
    published: watch::Sender<Option<Generation>>,
    reload: Mutex<ReloadState>,
    status: StatusLock<ListenerStatus>,
}

#[derive(Default)]
struct ReloadState {
    source_digest: Option<String>,
}

#[derive(Default)]
struct ListenerStatus {
    https_active: bool,
    http3_generation: Option<String>,
    last_error: Option<CertificateReloadError>,
}

#[derive(Clone, Copy)]
pub(in crate::public_ingress) enum Lane {
    Https,
    Http3,
}

pub(in crate::public_ingress) struct ListenerLease {
    runtime: Arc<PublicCertificates>,
    lane: Lane,
}

impl ListenerLease {
    pub(in crate::public_ingress) fn applied(&self, generation: &Generation) {
        let mut status = self.runtime.status.lock().expect("证书状态锁不可用");
        match self.lane {
            Lane::Https => status.https_active = true,
            Lane::Http3 => status.http3_generation = Some(generation.fingerprint.clone()),
        }
    }
}

impl Drop for ListenerLease {
    fn drop(&mut self) {
        let mut status = self.runtime.status.lock().expect("证书状态锁不可用");
        match self.lane {
            Lane::Https => status.https_active = false,
            Lane::Http3 => status.http3_generation = None,
        }
    }
}

impl PublicCertificates {
    pub(in crate::public_ingress) fn new(source: PublicIdentitySource) -> Arc<Self> {
        Arc::new(Self {
            source,
            published: watch::Sender::new(None),
            reload: Mutex::default(),
            status: StatusLock::default(),
        })
    }

    pub fn snapshot(&self) -> CertificateSnapshot {
        let current = self.published.borrow().clone();
        let status = self.status.lock().expect("证书状态锁不可用");
        let generation = current.as_ref().map(|item| item.fingerprint.clone());
        CertificateSnapshot {
            https_generation: generation.clone().filter(|_| status.https_active),
            http3_generation: status.http3_generation.clone(),
            expires_at: current.as_ref().map(|item| item.expires_at),
            loaded_at: current.as_ref().map(|item| item.loaded_at),
            last_error: status.last_error.map(CertificateReloadError::code),
            generation,
        }
    }

    pub(in crate::public_ingress) fn subscribe(&self) -> watch::Receiver<Option<Generation>> {
        self.published.subscribe()
    }

    pub(in crate::public_ingress) fn lease(self: &Arc<Self>, lane: Lane) -> ListenerLease {
        ListenerLease {
            runtime: self.clone(),
            lane,
        }
    }

    pub(in crate::public_ingress) async fn initial(&self) -> Result<Generation> {
        let mut reload = self.reload.lock().await;
        let current = self.published.borrow().clone();
        if let Some(current) = current.filter(|item| item.expires_at > tunnel_pki::now()) {
            return Ok(current);
        }
        self.load(&mut reload)
            .await
            .map_err(|error| anyhow::anyhow!(error.code()))?;
        self.published
            .borrow()
            .clone()
            .context("未加载 HTTPS 业务证书")
    }

    /// 只采集部署预先配置的证书材料，并在同一锁内比较期望代次。
    pub async fn refresh(
        &self,
        expected: Option<&str>,
    ) -> Result<CertificateSnapshot, CertificateReloadError> {
        let mut reload = self
            .reload
            .try_lock()
            .map_err(|_| CertificateReloadError::Busy)?;
        let matches = self
            .published
            .borrow()
            .as_ref()
            .map(|item| item.fingerprint.as_str())
            == expected;
        if !matches {
            return Err(CertificateReloadError::Stale);
        }
        self.load(&mut reload).await?;
        Ok(self.snapshot())
    }

    pub(in crate::public_ingress) async fn run(&self) -> Result<()> {
        let mut ticks = interval(RELOAD_PERIOD);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            if let Ok(mut reload) = self.reload.try_lock() {
                let _ = self.load(&mut reload).await;
            }
        }
    }

    async fn load(&self, reload: &mut ReloadState) -> Result<(), CertificateReloadError> {
        let result = timeout(LOAD_TIMEOUT, self.load_candidate(reload))
            .await
            .unwrap_or(Err(CertificateReloadError::Read));
        let mut status = self.status.lock().expect("证书状态锁不可用");
        let error = result.as_ref().err().copied();
        if let Some(error) = error.filter(|error| Some(*error) != status.last_error) {
            tracing::warn!(reason = error.code(), "公网业务证书更新未生效");
        }
        status.last_error = error;
        result
    }

    async fn load_candidate(&self, reload: &mut ReloadState) -> Result<(), CertificateReloadError> {
        let candidate = self
            .source
            .read()
            .await
            .map_err(|_| CertificateReloadError::Read)?;
        let digest = candidate.digest();
        if reload.source_digest.as_ref() == Some(&digest)
            && self
                .published
                .borrow()
                .as_ref()
                .is_some_and(|item| item.expires_at > tunnel_pki::now())
        {
            return Ok(());
        }
        let next = parse(candidate)
            .await
            .map_err(|_| CertificateReloadError::Invalid)?;
        let changed = self
            .published
            .borrow()
            .as_ref()
            .is_none_or(|old| old.fingerprint != next.fingerprint);
        if changed {
            tracing::info!(expires_at = next.expires_at, "公网业务证书已加载");
            self.published.send_replace(Some(next));
        }
        reload.source_digest = Some(digest);
        Ok(())
    }
}
