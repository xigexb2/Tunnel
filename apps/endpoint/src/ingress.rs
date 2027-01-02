//! Endpoint 公网入口配置接收器。

use anyhow::{Context, Result, ensure};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::{mpsc, watch};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    endpoint_ingress::{self, Applied, AppliedStatus, Config, Kind},
    endpoint_port_status::{
        Entry as PortEntry, Protocol as PortProtocol, Report as PortReport, Usage as PortUsage,
    },
};
#[path = "ingress_http3.rs"]
mod ingress_http3;
#[path = "ingress_listener.rs"]
mod ingress_listener;
#[path = "ingress_quic.rs"]
mod ingress_quic;
#[path = "ingress_stream.rs"]
mod ingress_stream;
#[path = "ingress_udp.rs"]
mod ingress_udp;

pub(crate) async fn run(
    mut configs: mpsc::Receiver<Config>,
    applied: mpsc::Sender<Applied>,
    status: Option<mpsc::Sender<PortReport>>,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<()> {
    let mut manager = Manager::new(gateway_endpoint, identity, status);
    loop {
        let expiration = manager.expiration();
        let config = tokio::select! {
            config = configs.recv() => config,
            _ = async {
                if let Some(deadline) = expiration { tokio::time::sleep_until(deadline).await; }
            }, if expiration.is_some() => {
                if let Some((grant, revision, sequence, digest)) = manager.expire().await {
                    let _ = applied.send(Applied {
                        grant,
                        revision,
                        sequence,
                        digest,
                        status: AppliedStatus::Rejected,
                        reason: Some("lease_expired".into()),
                    }).await;
                }
                continue;
            }
        };
        let Some(config) = config else { break };
        let result = manager.apply(config.clone()).await;
        let (status, reason) = match result {
            Ok(()) => (AppliedStatus::Applied, None),
            Err(error) => {
                tracing::warn!(grant = %config.grant, revision = %config.revision, %error, "Endpoint 入口配置未应用");
                (classify(&error), Some(reason_code(&error)))
            }
        };
        if applied
            .send(Applied {
                grant: config.grant,
                revision: config.revision,
                sequence: config.sequence,
                digest: config.digest.clone(),
                status,
                reason,
            })
            .await
            .is_err()
        {
            break;
        }
    }
    manager.stop().await;
    Ok(())
}

struct Manager {
    generation: u64,
    listeners: HashMap<uuid::Uuid, ingress_listener::ListenerHandle>,
    lease: Option<(tokio::time::Instant, uuid::Uuid, String, u64, String)>,
    last_sequence: u64,
    last_digest: String,
    last_status: Vec<PortEntry>,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    status: Option<mpsc::Sender<PortReport>>,
}

impl Manager {
    fn new(
        gateway_endpoint: String,
        identity: watch::Receiver<Arc<ActiveIdentity>>,
        status: Option<mpsc::Sender<PortReport>>,
    ) -> Self {
        Self {
            generation: 0,
            listeners: HashMap::new(),
            lease: None,
            last_sequence: 0,
            last_digest: String::new(),
            last_status: Vec::new(),
            gateway_endpoint,
            identity,
            status,
        }
    }

    async fn apply(&mut self, config: Config) -> Result<()> {
        config.validate().context("校验 Endpoint 入口配置")?;
        ensure!(
            config.routes.len() <= endpoint_ingress::MAX_ROUTES,
            "Endpoint 入口连接预算超限"
        );
        if self.last_sequence != 0 {
            ensure!(config.sequence != 0, "Endpoint 入口配置缺少单调序号");
        }
        if config.sequence != 0 {
            ensure!(
                config.sequence >= self.last_sequence,
                "Endpoint 入口配置序号倒退"
            );
            if config.sequence == self.last_sequence {
                ensure!(
                    config.digest == self.last_digest,
                    "Endpoint 入口配置序号与摘要不匹配"
                );
                if self
                    .lease
                    .as_ref()
                    .is_some_and(|lease| lease.1 == config.grant)
                {
                    self.lease = Some((
                        lease_deadline(&config),
                        config.grant,
                        config.revision.clone(),
                        config.sequence,
                        config.digest,
                    ));
                    self.send_status(
                        &config.revision,
                        config.lease_seconds,
                        self.last_status.clone(),
                    )
                    .await;
                    return Ok(());
                }
                ensure!(
                    self.lease.is_none(),
                    "Endpoint 入口配置序号重复但授权编号不一致"
                );
            }
        }
        let grant = config.grant;
        let revision = config.revision.clone();
        let sequence = config.sequence;
        let digest = config.digest.clone();
        let mut candidate = HashMap::with_capacity(config.routes.len());
        let mut entries = Vec::with_capacity(config.routes.len());
        for route in config.routes.iter().cloned() {
            let route_status = PortEntry {
                port: route.listen.port(),
                protocol: port_protocol(route.kind),
                usage: PortUsage::Used,
            };
            let handle = match ingress_listener::ListenerHandle::bind(
                route,
                grant,
                self.gateway_endpoint.clone(),
                self.identity.clone(),
            )
            .await
            {
                Ok(handle) => handle,
                Err(error) => {
                    // 只有真实 bind 失败才报告 Occupied。协议未支持、证书无效或策略
                    // 拒绝不能伪装成端口被占用，否则服务端会错误阻塞资源 CRUD。
                    // 候选监听尚未提交。配置失败时必须撤销旧监听，不能继续提供
                    // 已被服务端撤销或变更的业务入口。只有真实 bind 失败才报告
                    // Occupied，协议不支持、证书无效或策略拒绝统一报告空快照。
                    for listener in std::mem::take(&mut self.listeners).into_values() {
                        listener.stop().await;
                    }
                    self.lease = None;
                    self.last_status = if matches!(classify(&error), AppliedStatus::Occupied) {
                        vec![PortEntry {
                            usage: PortUsage::Occupied,
                            ..route_status
                        }]
                    } else {
                        Vec::new()
                    };
                    self.send_status(
                        &config.revision,
                        config.lease_seconds,
                        self.last_status.clone(),
                    )
                    .await;
                    return Err(error);
                }
            };
            entries.push(route_status);
            ensure!(
                candidate.insert(handle.id, handle).is_none(),
                "Endpoint 入口编号重复"
            );
        }
        self.generation = self.generation.wrapping_add(1);
        let previous = std::mem::replace(&mut self.listeners, candidate);
        for listener in previous.into_values() {
            listener.stop().await;
        }
        self.lease = Some((
            lease_deadline(&config),
            grant,
            revision,
            sequence,
            digest.clone(),
        ));
        if sequence != 0 {
            self.last_sequence = sequence;
            self.last_digest = digest;
        }
        self.last_status = entries.clone();
        self.send_status(&config.revision, config.lease_seconds, entries)
            .await;
        tracing::info!(generation = self.generation, "Endpoint 入口监听已原子替换");
        Ok(())
    }

    fn expiration(&self) -> Option<tokio::time::Instant> {
        self.lease.as_ref().map(|lease| lease.0)
    }

    async fn expire(&mut self) -> Option<(uuid::Uuid, String, u64, String)> {
        let (_, grant, revision, sequence, digest) = self.lease.take()?;
        for listener in std::mem::take(&mut self.listeners).into_values() {
            listener.stop().await;
        }
        self.send_status(&revision, 1, Vec::new()).await;
        tracing::info!(%grant, %revision, "Endpoint 入口租约已过期并撤销监听");
        Some((grant, revision, sequence, digest))
    }

    async fn stop(&mut self) {
        let revision = self.lease.as_ref().map(|lease| lease.2.clone());
        if let Some(revision) = revision {
            self.send_status(&revision, 1, Vec::new()).await;
        }
        self.lease = None;
        for listener in std::mem::take(&mut self.listeners).into_values() {
            listener.stop().await;
        }
    }

    async fn send_status(&self, revision: &str, lease_seconds: u8, entries: Vec<PortEntry>) {
        let Some(sender) = &self.status else { return };
        let report = PortReport {
            revision: revision.to_owned(),
            lease_seconds: lease_seconds.max(1),
            entries,
        };
        if let Err(error) = sender.send(report).await {
            tracing::debug!(%error, "Endpoint 端口状态接收端已关闭");
        }
    }
}

fn port_protocol(kind: Kind) -> PortProtocol {
    match kind {
        Kind::Tcp | Kind::Tls | Kind::Http | Kind::Https | Kind::Ws | Kind::Wss => {
            PortProtocol::Tcp
        }
        Kind::Udp | Kind::TlsUdp | Kind::Http3 | Kind::Quic => PortProtocol::Udp,
    }
}

fn lease_deadline(config: &Config) -> tokio::time::Instant {
    let seconds = if config.expires_at > 0 {
        let now = tunnel_pki::now();
        config.expires_at.saturating_sub(now).max(1) as u64
    } else {
        u64::from(config.lease_seconds)
    };
    tokio::time::Instant::now() + Duration::from_secs(seconds)
}

fn classify(error: &anyhow::Error) -> AppliedStatus {
    if error.to_string().contains("绑定 Endpoint") {
        AppliedStatus::Occupied
    } else if error.to_string().contains("尚未启用") {
        AppliedStatus::Unsupported
    } else {
        AppliedStatus::Rejected
    }
}

fn reason_code(error: &anyhow::Error) -> String {
    if error.to_string().contains("尚未启用") {
        "unsupported_protocol".into()
    } else if error.to_string().contains("绑定 Endpoint") {
        "listen_occupied".into()
    } else {
        "invalid_ingress_config".into()
    }
}
