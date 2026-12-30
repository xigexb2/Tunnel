//! 签发步骤只记录订单内的公开域名、固定阶段和错误类别。

use std::sync::{Arc, Mutex};
use tunnel_management::acme::{IssueError, IssueRequest};
use tunnel_storage::DomainAcmeLog;

pub(super) struct Progress {
    pub host: String,
    pub provider: &'static str,
    log: Arc<Mutex<DomainAcmeLog>>,
}

impl Progress {
    pub fn new(request: &IssueRequest) -> Self {
        Self {
            host: request.host.clone(),
            provider: request.provider.as_str(),
            log: request.diagnostics.clone(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, DomainAcmeLog> {
        self.log.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn stage(&self, stage: &'static str) {
        self.state().stage = stage.to_owned();
    }

    pub fn reason(&self, reason: &'static str) {
        self.state().reason.get_or_insert_with(|| reason.to_owned());
    }

    pub fn cleanup(&self, status: &'static str) {
        self.state().cleanup = status.to_owned();
    }

    pub fn failed(&self, error: &IssueError) {
        let log = self.state();
        tracing::warn!(target: "tunnel_console::server",
            runtime_event = "acme.step", domain = %self.host, provider = self.provider,
            stage = %log.stage, code = log.reason.as_deref().unwrap_or(error.as_str()),
            "ACME 签发步骤失败"
        );
    }
}

/// 只接收静态消息，禁止将服务商响应、验证值或签名参数作为日志正文。
macro_rules! step {
    ($progress:ident, $stage:literal, $message:literal $(,)?) => {{
        step!($progress, $stage, $progress.host, $message);
    }};
    ($progress:ident, $stage:literal, $domain:expr, $message:literal $(,)?) => {{
        $progress.stage($stage);
        tracing::info!(target: "tunnel_console::server", runtime_event = "acme.step", domain = %$domain,
            provider = $progress.provider, stage = $stage, $message);
    }};
}
pub(super) use step;
