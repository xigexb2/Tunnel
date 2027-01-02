//! Endpoint 按快照续租本地监听，单个端口冲突只影响该端口。

use anyhow::Result;
use std::{collections::HashMap, future::pending, io, sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, MissedTickBehavior, interval, sleep_until, timeout_at},
};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    endpoint_ingress::{Applied, AppliedStatus, Config, Kind},
    endpoint_port_status::{Entry, Report, Usage},
};
use uuid::Uuid;

use crate::config::Gateway;
use ingress_lease::{GrantHistory, Lease, protocol, receipt};
use ingress_listener::ListenerHandle;

#[path = "ingress_http3.rs"]
mod ingress_http3;
#[path = "ingress_lease.rs"]
mod ingress_lease;
#[path = "ingress_listener.rs"]
mod ingress_listener;
#[path = "ingress_quic.rs"]
mod ingress_quic;
#[path = "ingress_stream.rs"]
mod ingress_stream;
#[path = "ingress_udp.rs"]
mod ingress_udp;

/// 接收完整快照，同时处理租约到期、监听任务意外退出及占用端口恢复。
pub(crate) async fn run(
    mut configs: mpsc::Receiver<Config>,
    applied: mpsc::Sender<Applied>,
    status: Option<mpsc::Sender<Report>>,
    gateway_endpoint: Gateway,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<()> {
    let mut manager = Manager::new(gateway_endpoint, identity);
    let mut health = interval(Duration::from_secs(1));
    health.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut ack = None;
    let mut report = None;
    loop {
        let deadline = manager.current.as_ref().map(|lease| lease.deadline);
        // 控制连接背压期间仅保留最新快照的回执。发送队列不能阻塞强制撤销。
        let config = tokio::select! {
            biased;
            _ = async {
                match deadline {
                    Some(at) => sleep_until(at).await,
                    None => pending::<()>().await,
                }
            } => {
                if let Some(lease) = manager.close().await {
                    ack = Some(receipt(&lease.config, AppliedStatus::Rejected, Some("lease_expired")));
                    report = Some(lease.report(Vec::new()));
                    tracing::info!(revision = %lease.config.revision, "Endpoint 入口租约到期，已撤销监听");
                }
                continue;
            }
            _ = applied.closed() => break,
            permit = applied.reserve(), if ack.is_some() => {
                let Ok(permit) = permit else { break };
                if let Some(value) = ack.take() { permit.send(value); }
                continue;
            }
            permit = async {
                match &status {
                    Some(tx) => tx.reserve().await,
                    None => pending().await,
                }
            }, if report.is_some() => {
                let Ok(permit) = permit else { break };
                if let Some(value) = report.take() { permit.send(value); }
                continue;
            }
            incoming = configs.recv() => {
                let Some(config) = incoming else { break };
                Some(config)
            }
            _ = health.tick(), if deadline.is_some() => {
                if !manager.needs_repair() { continue; }
                None
            }
        };

        let fresh = config.is_some();
        let retired = if let Some(config) = config {
            match manager.prepare(&config) {
                Ok((deadline, gateway)) => manager.install(Lease { config, deadline }, gateway),
                Err(error) => {
                    tracing::warn!(revision = %config.revision, %error, "Endpoint 拒绝无效入口快照");
                    ack = Some(receipt(
                        &config,
                        AppliedStatus::Rejected,
                        Some("invalid_ingress_config"),
                    ));
                    continue;
                }
            }
        } else {
            Vec::new()
        };
        let Some(deadline) = manager.current.as_ref().map(|lease| lease.deadline) else {
            continue;
        };
        let Ok(Some(outcome)) = timeout_at(deadline, manager.reconcile(retired)).await else {
            // 下一轮优先执行过期分支，不发布已经失效的监听状态。
            continue;
        };
        if deadline <= Instant::now() {
            continue;
        }
        if (fresh || manager.outcome.as_ref() != Some(&outcome))
            && let Some(lease) = &manager.current
        {
            ack = Some(receipt(&lease.config, outcome.status, outcome.reason()));
            report = Some(lease.report(outcome.entries.clone()));
        }
        manager.outcome = Some(outcome);
    }

    if let Some(lease) = manager.close().await
        && let Some(tx) = status
    {
        let _ = tx.try_send(lease.report(Vec::new()));
    }
    Ok(())
}

/// 保留当前租约与已启动的监听，失败端口按有界指数退避恢复。
struct Manager {
    gateway_endpoint: Gateway,
    gateway: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    history: GrantHistory,
    current: Option<Lease>,
    listeners: HashMap<Uuid, ListenerHandle>,
    outcome: Option<Outcome>,
    retry: Option<Instant>,
    delay: Duration,
}

impl Manager {
    /// 未收到有效入口授权时不占用本地端口。
    fn new(gateway_endpoint: Gateway, identity: watch::Receiver<Arc<ActiveIdentity>>) -> Self {
        Self {
            gateway_endpoint,
            gateway: String::new(),
            identity,
            history: GrantHistory::default(),
            current: None,
            listeners: HashMap::new(),
            outcome: None,
            retry: None,
            delay: Duration::from_secs(2),
        }
    }

    /// 完成地址与授权校验后才允许替换当前快照。
    fn prepare(&mut self, config: &Config) -> Result<(Instant, String)> {
        let gateway = self.gateway_endpoint.resolve(config.gateway_port)?;
        let deadline = self.history.check(config, self.current.as_ref())?;
        Ok((deadline, gateway))
    }

    /// 保留配置未变的健康监听，批量停止已撤销、已修改或必须重新绑定的监听。
    fn install(&mut self, lease: Lease, gateway: String) -> Vec<ListenerHandle> {
        let next = &lease.config;
        let mut retired = Vec::new();
        if let Some(previous) = &self.current {
            let old = &previous.config;
            let routes: HashMap<_, _> = next.routes.iter().map(|route| (route.id, route)).collect();
            for route in &old.routes {
                let Some(handle) = self.listeners.get(&route.id) else {
                    continue;
                };
                // 续租会推进序号并重新计算摘要，只有实际监听配置决定是否重绑。
                if handle.is_running()
                    && self.gateway == gateway
                    && routes.get(&route.id).copied() == Some(route)
                    && (old.grant == next.grant || handle.replace_grant(next.grant))
                {
                    continue;
                }
                if let Some(mut handle) = self.listeners.remove(&route.id) {
                    handle.request_stop();
                    retired.push(handle);
                }
            }
            if old.revision != next.revision || self.gateway != gateway {
                self.delay = Duration::from_secs(2);
                self.outcome = None;
            }
        }
        self.gateway = gateway;
        self.current = Some(lease);
        retired
    }

    /// 健康检查只触发失效任务恢复及需要重试的端口，不重复编译正常监听的安全策略。
    fn needs_repair(&self) -> bool {
        self.retry.is_some_and(|at| at <= Instant::now())
            || self.listeners.values().any(|handle| !handle.is_running())
    }

    /// 等待旧端口释放后逐个尝试缺失项，始终汇总全部有效端口。
    async fn reconcile(&mut self, retired: Vec<ListenerHandle>) -> Option<Outcome> {
        for handle in retired {
            handle.stop().await;
        }
        let lease = self.current.as_ref()?;
        let mut outcome = Outcome {
            status: AppliedStatus::Applied,
            entries: Vec::with_capacity(lease.config.routes.len()),
            failures: HashMap::new(),
        };
        let mut retry = false;
        for route in &lease.config.routes {
            if Instant::now() >= lease.deadline {
                break;
            }
            let mut entry = Entry {
                protocol: protocol(route.kind),
                port: route.listen.port(),
                usage: Usage::Used,
            };
            if self
                .listeners
                .get(&route.id)
                .is_some_and(ListenerHandle::is_running)
            {
                outcome.entries.push(entry);
                continue;
            }
            if let Some(dead) = self.listeners.remove(&route.id) {
                dead.stop().await;
            }
            match ListenerHandle::bind(
                route.clone(),
                lease.config.grant,
                self.gateway.clone(),
                self.identity.clone(),
            )
            .await
            {
                Ok(handle) => {
                    tracing::info!(listen = %route.listen, protocol = ?route.kind, route = %route.id,
                        "Endpoint 入口监听成功");
                    self.listeners.insert(handle.id, handle);
                    outcome.entries.push(entry);
                }
                Err(error) => {
                    let failure = classify(route.kind, &error);
                    retry |= error.is::<io::Error>();
                    if failure == AppliedStatus::Occupied {
                        entry.usage = Usage::Occupied;
                        outcome.entries.push(entry);
                    }
                    // 同一快照可能同时存在证书错误和端口冲突，按入口独立去重。
                    outcome.failures.insert(route.id, failure);
                    if self
                        .outcome
                        .as_ref()
                        .and_then(|prev| prev.failures.get(&route.id))
                        != Some(&failure)
                    {
                        tracing::warn!(listen = %route.listen, protocol = ?route.kind, route = %route.id,
                            status = ?failure, %error, "Endpoint 入口监听失败");
                    }
                    if outcome.status == AppliedStatus::Applied
                        || failure == AppliedStatus::Rejected
                    {
                        outcome.status = failure;
                    }
                }
            }
        }
        self.retry = retry.then(|| Instant::now() + self.delay);
        self.delay = if retry {
            (self.delay * 2).min(Duration::from_secs(16))
        } else {
            Duration::from_secs(2)
        };
        Some(outcome)
    }

    /// 过期、控制器退出时先关闭全部接入，再释放租约和业务材料。
    async fn close(&mut self) -> Option<Lease> {
        for handle in self.listeners.values_mut() {
            handle.request_stop();
        }
        for (_, handle) in self.listeners.drain() {
            handle.stop().await;
        }
        self.retry = None;
        self.delay = Duration::from_secs(2);
        self.outcome = None;
        self.current.take()
    }
}

#[derive(PartialEq)]
struct Outcome {
    status: AppliedStatus,
    entries: Vec<Entry>,
    failures: HashMap<Uuid, AppliedStatus>,
}

impl Outcome {
    /// 限制回执为稳定原因码，不向控制面传回证书、策略或系统错误原文。
    fn reason(&self) -> Option<&'static str> {
        match self.status {
            AppliedStatus::Applied => None,
            AppliedStatus::Occupied => Some("listen_occupied"),
            AppliedStatus::Unsupported => Some("unsupported_protocol"),
            AppliedStatus::Rejected => Some("listener_unavailable"),
        }
    }
}

/// 只有操作系统明确报告地址已被使用，才可将端口记为外部占用。
fn classify(kind: Kind, error: &anyhow::Error) -> AppliedStatus {
    if error
        .downcast_ref::<io::Error>()
        .is_some_and(|cause| cause.kind() == io::ErrorKind::AddrInUse)
    {
        AppliedStatus::Occupied
    } else if kind == Kind::TlsUdp {
        AppliedStatus::Unsupported
    } else {
        AppliedStatus::Rejected
    }
}
