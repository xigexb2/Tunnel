//! 服务端故障时的客户端 DDNS 接管状态机。

use crate::DdnsMode;
use anyhow::{Result, ensure};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionOwner {
    Server,
    Client,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FallbackState {
    pub owner: ExecutionOwner,
    pub consecutive_server_failures: u16,
    pub lease_until: Option<i64>,
}

impl Default for FallbackState {
    fn default() -> Self {
        Self {
            owner: ExecutionOwner::Server,
            consecutive_server_failures: 0,
            lease_until: None,
        }
    }
}

pub struct ClientFallbackCoordinator {
    threshold: u16,
    lease_secs: i64,
    mode: DdnsMode,
    state: FallbackState,
}

impl ClientFallbackCoordinator {
    pub fn new(mode: DdnsMode, threshold: u16, lease_secs: i64) -> Result<Self> {
        ensure!(
            mode != DdnsMode::ServerManaged,
            "服务端托管模式不能启用客户端接管"
        );
        ensure!((1..=100).contains(&threshold), "客户端接管失败阈值无效");
        ensure!((60..=86_400).contains(&lease_secs), "客户端接管租约无效");
        Ok(Self {
            threshold,
            lease_secs,
            mode,
            state: FallbackState::default(),
        })
    }

    pub fn state(&self) -> FallbackState {
        self.state
    }

    pub fn record_server_failure(&mut self) {
        self.state.consecutive_server_failures =
            self.state.consecutive_server_failures.saturating_add(1);
    }

    pub fn record_server_success(&mut self) {
        self.state.consecutive_server_failures = 0;
        if self.state.owner == ExecutionOwner::Server {
            self.state.lease_until = None;
        }
    }

    pub fn can_client_takeover(&self, now: i64) -> bool {
        if self.mode == DdnsMode::ClientManaged {
            return true;
        }
        self.mode == DdnsMode::Hybrid
            && self.state.owner == ExecutionOwner::Server
            && self.state.consecutive_server_failures >= self.threshold
            && self.state.lease_until.is_none_or(|until| until <= now)
    }

    pub fn start_client_takeover(&mut self, now: i64) -> Result<()> {
        ensure!(self.can_client_takeover(now), "当前不允许客户端接管 DDNS");
        self.state.owner = ExecutionOwner::Client;
        self.state.lease_until = Some(now.saturating_add(self.lease_secs));
        Ok(())
    }

    pub fn client_update_succeeded(&mut self, now: i64) -> Result<()> {
        ensure!(
            self.state.owner == ExecutionOwner::Client,
            "当前不是客户端 DDNS 接管状态"
        );
        self.state.lease_until = Some(now.saturating_add(self.lease_secs));
        Ok(())
    }

    pub fn server_resume(&mut self) {
        self.state.owner = ExecutionOwner::Server;
        self.state.consecutive_server_failures = 0;
        self.state.lease_until = None;
    }
}
