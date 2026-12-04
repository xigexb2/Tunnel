//! QUIC 握手从内存快照按域名选择已校验的业务证书

use super::super::https::{
    domain_tls,
    identity::{Generation, Lane, PublicCertificates},
};
use super::server_config;
use anyhow::Result;
use futures_util::{StreamExt, stream};
use rustls::{
    ServerConfig,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use tokio::{
    sync::watch,
    time::{MissedTickBehavior, interval, timeout},
};
use tunnel_session::State;
use tunnel_storage::{PublicDomain, normalize_public_host};

const REFRESH_PERIOD: Duration = Duration::from_secs(5);
const REFRESH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SNAPSHOT_AGE: Duration = Duration::from_secs(12);
const LOAD_CONCURRENCY: usize = 4;

pub(in crate::public_ingress) struct Registry {
    updates: watch::Sender<Arc<Binding>>,
}

impl Registry {
    pub(in crate::public_ingress) fn new() -> Result<Self> {
        let initial = Binding::new(Snapshot::default())?;
        Ok(Self {
            updates: watch::Sender::new(Arc::new(initial)),
        })
    }

    pub(super) fn current(&self) -> Arc<Binding> {
        self.updates.borrow().clone()
    }

    pub(in crate::public_ingress) async fn refresh(
        &self,
        state: &State,
        fallback: Option<Arc<PublicCertificates>>,
    ) -> Result<()> {
        refresh(state, fallback, &self.updates).await
    }
}

pub(super) struct Binding {
    pub config: Arc<quinn::ServerConfig>,
    pub snapshot: Arc<Snapshot>,
}

impl Binding {
    pub(super) fn new(snapshot: Snapshot) -> Result<Self> {
        let snapshot = Arc::new(snapshot);
        Ok(Self {
            config: Arc::new(server_config(&tls(snapshot.clone()))?),
            snapshot,
        })
    }
}

pub(super) fn tls(resolver: Arc<Snapshot>) -> ServerConfig {
    ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_cert_resolver(resolver)
}

#[derive(Default)]
pub(super) struct Snapshot {
    loaded_at: Mutex<Option<Instant>>,
    domains: HashMap<String, Domain>,
    fallback: Option<Generation>,
}

struct Domain {
    owner: String,
    configured: bool,
    certificate: Option<Generation>,
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("业务证书快照")
            .field("domains", &self.domains.len())
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for Snapshot {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = normalize_public_host(hello.server_name()?).ok()?;
        self.certificate(&name)?.config.cert_resolver.resolve(hello)
    }
}

impl Snapshot {
    pub(super) fn fresh(&self) -> bool {
        self.loaded_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|stamp| stamp.elapsed() < MAX_SNAPSHOT_AGE)
    }

    fn keep_binding(&self, next: &Self) -> bool {
        fn fingerprint(generation: Option<&Generation>) -> Option<&str> {
            generation.map(|item| item.fingerprint.as_str())
        }
        if fingerprint(self.fallback.as_ref()) != fingerprint(next.fallback.as_ref())
            || self.domains.len() != next.domains.len()
            || !self.domains.iter().all(|(name, entry)| {
                next.domains.get(name).is_some_and(|new| {
                    entry.owner == new.owner
                        && entry.configured == new.configured
                        && fingerprint(entry.certificate.as_ref())
                            == fingerprint(new.certificate.as_ref())
                })
            })
        {
            return false;
        }
        let stamp = *next
            .loaded_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *self
            .loaded_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = stamp;
        true
    }

    pub(super) fn expires_at(&self, name: &str) -> Option<i64> {
        self.certificate(name).map(|item| item.expires_at)
    }

    fn certificate(&self, name: &str) -> Option<&Generation> {
        if !self.fresh() {
            return None;
        }
        let exact = self.domains.get(name);
        let wildcard = name
            .split_once('.')
            .and_then(|(_, suffix)| self.domains.get(&format!("*.{suffix}")));
        // 已登记的精确域名仅可匹配同账号的通配证书。
        let configured = exact.filter(|entry| entry.configured).or_else(|| {
            wildcard.filter(|entry| {
                entry.configured && exact.is_none_or(|exact| exact.owner == entry.owner)
            })
        });
        let certificate = match configured {
            Some(entry) => entry.certificate.as_ref(),
            None => self.fallback.as_ref(),
        };
        certificate.filter(|certificate| certificate.expires_at > tunnel_pki::now())
    }

    async fn load(&self, state: &State, fallback: Option<Generation>) -> Result<Self> {
        let started = Instant::now();
        let web_hosts = WebHosts::load(state).await?;
        let mut domains = HashMap::with_capacity(self.domains.len());
        if web_hosts.has_wildcard {
            let mut cursor = String::new();
            loop {
                let page = state.db.public_domains_after(&cursor).await?;
                let Some(last) = page.last() else { break };
                cursor.clone_from(&last.host);
                let page = page
                    .into_iter()
                    .filter(|domain| web_hosts.covers(&domain.host));
                self.add_domains(state, &mut domains, page).await;
            }
        } else {
            let candidates: Vec<_> = web_hosts
                .names
                .union(&web_hosts.certificate_wildcards)
                .cloned()
                .collect();
            for names in candidates.chunks(32) {
                let page = state.db.public_domain_candidates(names).await?;
                self.add_domains(state, &mut domains, page).await;
            }
        }
        Ok(Self {
            loaded_at: Mutex::new(Some(started)),
            domains,
            fallback,
        })
    }

    async fn add_domains(
        &self,
        state: &State,
        domains: &mut HashMap<String, Domain>,
        page: impl IntoIterator<Item = PublicDomain>,
    ) {
        let mut entries = stream::iter(page)
            .map(|domain| self.load_domain(state, domain))
            .buffer_unordered(LOAD_CONCURRENCY);
        while let Some((host, entry)) = entries.next().await {
            domains.insert(host, entry);
        }
    }

    async fn load_domain(&self, state: &State, domain: PublicDomain) -> (String, Domain) {
        let configured = domain.certificate.is_some();
        let certificate = match domain.certificate.as_ref() {
            Some(meta) if meta.expires_at > tunnel_pki::now() => {
                let previous = self
                    .domains
                    .get(&domain.host)
                    .filter(|entry| entry.owner == domain.owner)
                    .and_then(|entry| entry.certificate.as_ref())
                    .filter(|entry| entry.fingerprint == meta.fingerprint);
                match previous {
                    Some(certificate) => Some(certificate.clone()),
                    None => match domain_tls::load(state, &domain).await {
                        Ok(certificate) => Some(certificate),
                        Err(error) => {
                            tracing::debug!(domain = %domain.host, %error, "HTTP/3 域名证书未加载");
                            None
                        }
                    },
                }
            }
            _ => None,
        };
        (
            domain.host,
            Domain {
                owner: domain.owner,
                configured,
                certificate,
            },
        )
    }
}

#[derive(Default)]
struct WebHosts {
    names: HashSet<String>,
    certificate_wildcards: HashSet<String>,
    has_wildcard: bool,
}

impl WebHosts {
    async fn load(state: &State) -> Result<Self> {
        let mut active = Self::default();
        let mut cursor = String::new();
        loop {
            let page = state.db.enabled_web_hosts_after(&cursor).await?;
            let Some(last) = page.last() else {
                return Ok(active);
            };
            cursor.clone_from(last);
            for name in page {
                active.has_wildcard |= name.starts_with("*.");
                if let Some((_, suffix)) = name.split_once('.')
                    && suffix.contains('.')
                {
                    active.certificate_wildcards.insert(format!("*.{suffix}"));
                }
                active.names.insert(name);
            }
        }
    }

    fn covers(&self, domain: &str) -> bool {
        if self.names.contains(domain) || self.certificate_wildcards.contains(domain) {
            return true;
        }
        let mut name = domain;
        while let Some((_, suffix)) = name.split_once('.') {
            if !suffix.contains('.') {
                break;
            }
            if self.names.contains(&format!("*.{suffix}")) {
                return true;
            }
            name = suffix;
        }
        false
    }
}

async fn refresh(
    state: &State,
    fallback: Option<Arc<PublicCertificates>>,
    updates: &watch::Sender<Arc<Binding>>,
) -> Result<()> {
    let mut changes = state.domain_certificates_changed.subscribe();
    let mut files = fallback.as_ref().map(|runtime| runtime.subscribe());
    let lease = fallback.as_ref().map(|runtime| runtime.lease(Lane::Http3));
    let mut timer = interval(REFRESH_PERIOD);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = timer.tick() => {}
            _ = changes.changed() => {}
            _ = async {
                match &mut files {
                    Some(files) => { let _ = files.changed().await; }
                    None => std::future::pending().await,
                }
            } => {}
        }
        let previous = updates.borrow().clone();
        let file = files
            .as_mut()
            .and_then(|files| files.borrow_and_update().clone());
        match timeout(REFRESH_TIMEOUT, previous.snapshot.load(state, file)).await {
            Ok(Ok(snapshot)) => {
                if let (Some(lease), Some(fallback)) = (&lease, &snapshot.fallback) {
                    lease.applied(fallback);
                }
                if !previous.snapshot.keep_binding(&snapshot) {
                    updates.send_replace(Arc::new(Binding::new(snapshot)?));
                }
            }
            Ok(Err(error)) => tracing::debug!(%error, "HTTP/3 证书快照更新失败"),
            Err(_) => tracing::debug!("HTTP/3 证书快照更新超时"),
        }
    }
}
