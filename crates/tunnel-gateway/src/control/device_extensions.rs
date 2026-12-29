//! 扩展续租与应用回执始终绑定当前设备控制代次

use super::managed_visitors::VisitorControl;
use anyhow::{Result, ensure};
use std::time::Duration;
use tokio::time::Instant;
use tunnel_ddns;
use tunnel_protocol::{
    Request, Response,
    device_extensions::{Config, LEASE_SECONDS, VirtualNetwork},
};
use tunnel_session::State;
use tunnel_storage::Client;
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

/// 正常采样间隔为 15 秒，预留网络抖动余量。进入共享控制索引前先限频。
const MIN_RESOURCE_INTERVAL: Duration = Duration::from_secs(10);

pub(super) struct RuntimeControl<'a> {
    owner: &'a str,
    device: &'a Client,
    generation: Uuid,
    session: String,
    dispatched: Option<i64>,
    acknowledged: Option<(i64, bool)>,
    logs_enabled: bool,
    ddns_enabled: bool,
    log_poll_pending: bool,
    last_resource_report: Option<Instant>,
}

impl<'a> RuntimeControl<'a> {
    pub(super) fn new(
        owner: &'a str,
        device: &'a Client,
        generation: Uuid,
        logs_enabled: bool,
        ddns_enabled: bool,
    ) -> Self {
        Self {
            owner,
            device,
            generation,
            session: generation.to_string(),
            dispatched: None,
            acknowledged: None,
            logs_enabled,
            ddns_enabled,
            log_poll_pending: false,
            last_resource_report: None,
        }
    }

    pub(super) async fn poll_logs(&mut self, socket: &mut Socket) -> Result<()> {
        if self.logs_enabled {
            wire::send(socket, &Response::DeviceLogPoll).await?;
            self.log_poll_pending = true;
        }
        Ok(())
    }

    pub(super) async fn send(
        &mut self,
        state: &State,
        socket: &mut Socket,
        visitor: Option<&VisitorControl<'_>>,
    ) -> Result<()> {
        let extensions = state.db.device_extensions(&self.device.id).await?;
        let revision = extensions.revision.parse::<i64>()?;
        let (grant, routes) = match visitor {
            Some(visitor) if !extensions.profile.virtual_networks.is_empty() => {
                let mut routes = visitor.routes(state).await?;
                routes.retain(|route| {
                    extensions.profile.virtual_networks.iter().any(|network| {
                        matches!(network, VirtualNetwork::Visitor { path, .. } if *path == route.path)
                    })
                });
                (Some(visitor.grant), routes)
            }
            _ => (None, Vec::new()),
        };
        let ddns = self.ddns_assignments(state).await?;
        let config = Config {
            session: self.generation,
            revision: extensions.revision,
            lease_seconds: LEASE_SECONDS,
            visitor_grant: grant,
            visitor_routes: routes,
            profile: extensions.profile,
            ddns,
        };
        wire::send(socket, &Response::DeviceRuntimeConfig { config }).await?;
        if revision > 0
            && self.dispatched != Some(revision)
            && state
                .db
                .dispatch_device_extensions(self.owner, &self.device.id, revision, &self.session)
                .await?
        {
            self.dispatched = Some(revision);
            self.acknowledged = None;
        }
        Ok(())
    }

    /// 等待其他配置回执时仍接收本代控制连接的资源、扩展回执和设备日志。
    pub(super) async fn handle_request(
        &mut self,
        state: &State,
        socket: &mut Socket,
        request: &Request,
    ) -> Result<bool> {
        match request {
            Request::DeviceResources { report } => {
                let now = Instant::now();
                if self
                    .last_resource_report
                    .is_none_or(|last| now.duration_since(last) >= MIN_RESOURCE_INTERVAL)
                {
                    self.last_resource_report = Some(now);
                    tunnel_session::metrics::communication::resources();
                    state
                        .record_device_resources(&self.device.id, self.generation, *report)
                        .await;
                }
            }
            Request::DeviceRuntimeApplied {
                session,
                revision,
                applied,
            } => {
                self.acknowledge(state, *session, revision, *applied)
                    .await?;
            }
            Request::DdnsObservation {
                task_id,
                observed_address,
                family,
                observed_at,
                sequence,
                config_revision,
            } if self.ddns_enabled => {
                let family = match family {
                    tunnel_protocol::ddns::AddressFamily::Ipv4 => tunnel_ddns::AddressFamily::Ipv4,
                    tunnel_protocol::ddns::AddressFamily::Ipv6 => tunnel_ddns::AddressFamily::Ipv6,
                };
                let observation = tunnel_ddns::ProbeObservation {
                    task_id: *task_id,
                    client_id: self.device.id.parse()?,
                    probe_id: format!("control:{sequence}"),
                    observed: tunnel_ddns::normalize_address(observed_address, family)?,
                    observed_at: *observed_at,
                    sequence: *sequence,
                    config_revision: *config_revision,
                };
                let decision = state
                    .db
                    .observe_ddns(self.owner, &observation, tunnel_pki::now())
                    .await?;
                tracing::debug!(task = %task_id, ?decision, "已处理客户端 DDNS 公网地址观测");
            }
            Request::DdnsClientUpdateResult { task_id, .. } if self.ddns_enabled => {
                tracing::debug!(task = %task_id, "忽略客户端 DDNS 更新回执，任务统一由服务端更新");
            }
            Request::DeviceLogs {
                batch_id,
                records,
                dropped,
            } if self.log_poll_pending => {
                self.log_poll_pending = false;
                super::device_logs::handle(
                    state,
                    socket,
                    &self.device.id,
                    self.generation,
                    *batch_id,
                    records,
                    *dropped,
                )
                .await?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub(super) async fn acknowledge(
        &mut self,
        state: &State,
        session: Uuid,
        revision: &str,
        applied: bool,
    ) -> Result<()> {
        ensure!(revision.len() <= 19, "设备扩展回执格式无效");
        let revision = revision.parse::<i64>()?;
        if session != self.generation
            || self.dispatched != Some(revision)
            || self.acknowledged == Some((revision, applied))
        {
            return Ok(());
        }
        let current = state
            .controls
            .lock()
            .await
            .get(&self.device.id)
            .is_some_and(|control| control.managed && control.generation == self.generation);
        if current {
            state
                .db
                .ack_device_extensions(
                    self.owner,
                    &self.device.id,
                    revision,
                    &self.session,
                    applied,
                )
                .await?;
            self.acknowledged = Some((revision, applied));
            if applied {
                tunnel_session::metrics::communication::applied();
            } else {
                tunnel_session::metrics::communication::apply_failed();
            }
        }
        Ok(())
    }

    /// 仅为明确声明 DDNS 能力的客户端读取和组装任务，避免新字段破坏旧客户端。
    async fn ddns_assignments(
        &self,
        state: &State,
    ) -> Result<Vec<tunnel_protocol::ddns::Assignment>> {
        if !self.ddns_enabled {
            return Ok(Vec::new());
        }
        let rows = state
            .db
            .ddns_tasks_for_client(self.owner, self.device.id.parse()?)
            .await?;
        let mut assignments = Vec::with_capacity(rows.len());
        for row in rows {
            // 文本记录由服务端手动维护，不下发给只能探测公网地址的客户端。
            if !row.task.record_kind.is_address_record() {
                continue;
            }
            assignments.push(tunnel_protocol::ddns::Assignment {
                task_id: row.task.id,
                revision: row.task.revision,
                urls: row.task.probe_urls.clone(),
                family: match row.task.record_type {
                    tunnel_ddns::AddressFamily::Ipv4 => tunnel_protocol::ddns::AddressFamily::Ipv4,
                    tunnel_ddns::AddressFamily::Ipv6 => tunnel_protocol::ddns::AddressFamily::Ipv6,
                },
                interval_secs: row.task.interval_secs,
                sequence: row.state.last_sequence.saturating_add(1),
                // 客户端只负责探测公网地址，DNS 凭据和更新操作始终保留在服务端。
                client_provider: None,
            });
        }
        Ok(assignments)
    }
}
