//! 扩展续租与应用回执始终绑定当前设备控制代次

use super::managed_visitors::VisitorControl;
use anyhow::{Result, ensure};
use std::time::Duration;
use tokio::time::Instant;
use tunnel_ddns;
use tunnel_protocol::{
    Request, Response,
    ddns::ClientProvider,
    device_extensions::{Config, LEASE_SECONDS, VirtualNetwork},
};
use tunnel_session::State;
use tunnel_storage::{Client, DdnsTaskRow};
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
            Request::DdnsClientUpdateResult {
                task_id,
                address,
                family,
                record_id,
                success,
            } if self.ddns_enabled => {
                let family = match family {
                    tunnel_protocol::ddns::AddressFamily::Ipv4 => tunnel_ddns::AddressFamily::Ipv4,
                    tunnel_protocol::ddns::AddressFamily::Ipv6 => tunnel_ddns::AddressFamily::Ipv6,
                };
                let address = tunnel_ddns::normalize_address(address, family)?;
                state
                    .db
                    .record_ddns_client_result(
                        self.owner,
                        self.device.id.parse()?,
                        *task_id,
                        address,
                        record_id.clone(),
                        *success,
                        tunnel_pki::now(),
                    )
                    .await?;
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
                client_provider: client_provider(state, &row).await?,
            });
        }
        Ok(assignments)
    }
}

/// 为客户端自助更新组装短时凭据。服务端托管任务不会把凭据下发到设备。
async fn client_provider(state: &State, row: &DdnsTaskRow) -> Result<Option<ClientProvider>> {
    if matches!(row.task.mode, tunnel_ddns::DdnsMode::ServerManaged) {
        return Ok(None);
    }
    let Some(credential_id) = row.task.credential_id.as_deref() else {
        return Ok(None);
    };
    let Some(cipher) = state.domain_key_cipher.as_ref() else {
        return Ok(None);
    };
    let Some(credential) = state
        .db
        .ddns_credential(row.task.owner.as_str(), credential_id)
        .await?
    else {
        return Ok(None);
    };
    let credentials = match cipher.open_ddns_credentials(
        &row.task.owner,
        &credential.credential_id,
        &credential.sealed,
    ) {
        Ok(value) => value,
        Err(error) => {
            tracing::debug!(task = %row.task.id, %error, "客户端 DDNS 凭据解密失败");
            return Ok(None);
        }
    };
    let takeover = matches!(row.task.mode, tunnel_ddns::DdnsMode::ClientManaged)
        || (row.task.client_fallback && client_takeover(&row.state));
    Ok(Some(ClientProvider {
        kind: credential.provider,
        credentials: credentials.as_str().to_owned(),
        zone: row.task.zone.clone(),
        record_name: row.task.record_name.clone(),
        ttl: row.task.ttl,
        owner_marker: format!("xigexb-tunnel:{}", row.task.id),
        takeover,
        record_id: row.state.last_provider_record_id.clone(),
        last_written: row.state.last_written,
    }))
}

fn client_takeover(state: &tunnel_ddns::DdnsTaskState) -> bool {
    if state.state == tunnel_ddns::DdnsState::Conflict {
        return true;
    }
    state.state == tunnel_ddns::DdnsState::Backoff
        && state
            .failure_code
            .as_deref()
            .and_then(|value| value.strip_prefix("retry:"))
            .and_then(|value| value.parse::<u16>().ok())
            .is_some_and(|attempt| attempt >= 3)
}
