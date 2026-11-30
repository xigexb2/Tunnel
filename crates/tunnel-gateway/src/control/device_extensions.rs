//! 扩展续租与应用回执始终绑定当前设备控制代次

use super::managed_visitors::VisitorControl;
use anyhow::{Result, ensure};
use tunnel_protocol::{
    Request, Response,
    device_extensions::{Config, LEASE_SECONDS, VirtualNetwork},
};
use tunnel_session::State;
use tunnel_storage::Device;
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

pub(super) struct RuntimeControl<'a> {
    owner: &'a str,
    device: &'a Device,
    generation: Uuid,
    wire_session: Uuid,
    session: String,
    dispatched: Option<i64>,
    acknowledged: Option<(i64, bool)>,
    logs_enabled: bool,
    log_poll_pending: bool,
}

impl<'a> RuntimeControl<'a> {
    pub(super) fn new(
        owner: &'a str,
        device: &'a Device,
        generation: Uuid,
        logs_enabled: bool,
        runtime_session: bool,
    ) -> Self {
        Self {
            owner,
            device,
            generation,
            wire_session: if runtime_session {
                generation
            } else {
                Uuid::nil()
            },
            session: generation.to_string(),
            dispatched: None,
            acknowledged: None,
            logs_enabled,
            log_poll_pending: false,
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
        let config = Config {
            session: self.wire_session,
            revision: extensions.revision,
            role: self.device.role.clone(),
            lease_seconds: LEASE_SECONDS,
            visitor_grant: grant,
            visitor_routes: routes,
            profile: extensions.profile,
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

    /// 等待其他配置回执时仍接收当前控制连接的扩展回执和设备日志。
    pub(super) async fn handle_request(
        &mut self,
        state: &State,
        socket: &mut Socket,
        request: &Request,
    ) -> Result<bool> {
        match request {
            Request::DeviceRuntimeApplied {
                session,
                revision,
                applied,
            } => {
                self.acknowledge(state, *session, revision, *applied)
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
        if session != self.wire_session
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
}
