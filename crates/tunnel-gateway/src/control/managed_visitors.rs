//! 配置确认后才向该控制会话发放访问权限。

use anyhow::{Context, Result, bail};
use std::{collections::HashSet, time::Duration};
use tunnel_protocol::{
    Request, Response,
    managed_visitors::{Config, LEASE_SECONDS, Route},
};
use tunnel_session::{State, VisitorLease};
use tunnel_storage::{VisitorConfigOperation, VisitorDispatchOutcome};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

pub(super) struct VisitorControl<'a> {
    pub owner: &'a str,
    pub device: &'a str,
    pub generation: Uuid,
    pub grant: Uuid,
    pub xtcp_retry: bool,
    pub listener_reserve: bool,
    pub visitor_source: bool,
    pub active: bool,
}

impl VisitorControl<'_> {
    pub(super) async fn routes(&self, state: &State) -> Result<Vec<Route>> {
        // 已停用的路径在排空期仍续租本地监听，新业务由持久映射状态拒绝。
        let draining = state.draining_paths(self.owner).await;
        let mut routes = state
            .db
            .managed_visitor_routes(
                self.owner,
                self.device,
                self.xtcp_retry,
                self.visitor_source,
                &draining,
            )
            .await?;
        if !self.listener_reserve {
            routes.retain(|route| route.listen.ip().is_loopback());
        }
        Ok(routes)
    }

    pub(super) async fn renew(
        &mut self,
        state: &State,
        socket: &mut Socket,
        liveness: &super::liveness::Liveness,
        mut runtime: Option<&mut super::device_extensions::RuntimeControl<'_>>,
    ) -> Result<()> {
        let session = self.generation.to_string();
        let (routes, operations) = {
            let _guard = state.mapping_gate.read().await;
            let routes = self.routes(state).await?;
            let listeners: HashSet<_> = routes.iter().map(|route| route.path.as_str()).collect();
            let operations: Vec<_> = state
                .db
                .visitor_dispatch_candidates(self.owner, self.device, &session)
                .await?
                .into_iter()
                .filter(|operation| {
                    operation.matches_listener(listeners.contains(operation.path.as_str()))
                })
                .collect();
            if operations.iter().any(|op| op.needs_dispatch(&session)) {
                let controls = state.controls.lock().await;
                if controls.get(self.device).is_none_or(|control| {
                    control.generation != self.generation || control.commands.is_closed()
                }) {
                    return Ok(());
                }
                state
                    .db
                    .begin_visitor_dispatch((self.owner, self.device, &session), &operations)
                    .await?;
            }
            (routes, operations)
        };
        if routes.is_empty() && operations.is_empty() && !self.active {
            return Ok(());
        }
        let has_routes = !routes.is_empty();
        // 相同路由也有独立的续租回执，避免重放先前确认延长访问。
        let revision = Uuid::new_v4().to_string();
        let config = Config {
            grant: self.grant,
            revision,
            lease_seconds: LEASE_SECONDS,
            routes,
        };
        if let Err(error) = wire::send(
            socket,
            &Response::VisitorConfig {
                config: config.clone(),
            },
        )
        .await
        {
            self.finish(
                state,
                &session,
                &operations,
                VisitorDispatchOutcome::SendFailed,
                None,
            )
            .await?;
            return Err(error);
        }
        let applied = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let request = liveness
                    .read(socket)
                    .await?
                    .context("访问端控制连接已关闭")?;
                if let Some(runtime) = runtime.as_deref_mut()
                    && runtime.handle_request(state, socket, &request).await?
                {
                    continue;
                }
                match request {
                    Request::VisitorConfigApplied {
                        grant,
                        revision,
                        applied,
                    } if grant == self.grant && revision == config.revision => return Ok(applied),
                    Request::VisitorConfigApplied { .. }
                    | Request::VisitorListenerReserved { .. } => {}
                    Request::ConfigSnapshot { .. } => {}
                    _ => bail!("访问端配置确认格式无效"),
                }
            }
        })
        .await;
        let (outcome, error) = match applied {
            Ok(Ok(true)) => (VisitorDispatchOutcome::Applied, None),
            Ok(Ok(false)) => (VisitorDispatchOutcome::Rejected, None),
            Ok(Err(error)) => (VisitorDispatchOutcome::AckFailed, Some(error)),
            Err(error) => (VisitorDispatchOutcome::AckTimeout, Some(error.into())),
        };
        self.finish(state, &session, &operations, outcome, Some(&config))
            .await?;
        self.active = has_routes;
        match error {
            Some(error) => Err(error).context("访问端配置确认失败"),
            None => Ok(()),
        }
    }

    async fn finish(
        &self,
        state: &State,
        session: &str,
        operations: &[VisitorConfigOperation],
        outcome: VisitorDispatchOutcome,
        config: Option<&Config>,
    ) -> Result<()> {
        let _guard = state.mapping_gate.read().await;
        let mut lease = None;
        if matches!(outcome, VisitorDispatchOutcome::Applied)
            && let Some(config) = config
        {
            let latest = self.routes(state).await?;
            if latest != config.routes {
                // 旧快照仍然可以有明确的审计，但无法激活任何已变更监听。
                return Ok(());
            }
            lease = Some(VisitorLease::new(config));
        }
        let mut controls = state.controls.lock().await;
        let Some(control) = controls.get_mut(self.device).filter(|control| {
            control.generation == self.generation && !control.commands.is_closed()
        }) else {
            return Ok(());
        };
        state
            .db
            .finish_visitor_dispatch((self.owner, self.device, session), operations, outcome)
            .await?;
        control.replace_visitor_lease(lease);
        Ok(())
    }
}
