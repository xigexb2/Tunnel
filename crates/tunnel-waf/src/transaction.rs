//! 主进程内的 ModSecurity 事务生命周期。

use crate::{Decision, Engine, Request, Response, finding};
use anyhow::{Result, bail, ensure};
use modsecurity::Transaction as ModSecurityTransaction;
use std::time::{Duration, Instant};

/// 跨请求和响应阶段共享同一个 ModSecurity 事务。
///
/// 事务借用不可变规则集，因此可以安全地在一次异步转发期间保留，
/// 同时让请求阶段和响应阶段共享 TX、异常分数以及持久集合更新。
pub struct Session<'a> {
    transaction: ModSecurityTransaction<'a>,
    mode: crate::WafMode,
    max_header_bytes: usize,
    max_body_bytes: usize,
    deadline: Instant,
    timed_out: bool,
    interrupted: bool,
    logged: bool,
}

impl<'a> Session<'a> {
    /// 创建事务并完整执行连接、URI、请求头和请求体阶段。
    pub(crate) fn new(engine: &'a Engine, request: &Request<'_>) -> Self {
        let mut transaction = ModSecurityTransaction::new(&engine.modsecurity, &engine.rules, None);
        transaction.process_connection(
            request.remote_addr.unwrap_or("0.0.0.0"),
            request.remote_port.unwrap_or(0),
            request.server_addr.unwrap_or("0.0.0.0"),
            request.server_port.unwrap_or(0),
        );
        let mut session = Self {
            transaction,
            mode: engine.policy.mode,
            max_header_bytes: engine.policy.limits.max_header_bytes,
            max_body_bytes: engine.policy.limits.max_body_bytes,
            deadline: Instant::now()
                + Duration::from_millis(engine.policy.limits.request_timeout_ms),
            timed_out: false,
            interrupted: false,
            logged: false,
        };
        session.interrupted = session.transaction.intervention().is_some();
        session.update_timeout();
        if session.interrupted || session.timed_out {
            return session;
        }
        let version = super::http_version(request.protocol);
        session.transaction.process_uri(
            request.path.as_bytes(),
            request.method.as_bytes(),
            version.as_bytes(),
        );
        for header in request.headers {
            session
                .transaction
                .add_request_header(header.name.as_bytes(), header.value.as_bytes());
        }
        session.transaction.process_request_headers();
        session.interrupted = session.transaction.intervention().is_some();
        session.update_timeout();
        if session.interrupted || session.timed_out {
            return session;
        }
        session.transaction.append_request_body(request.body);
        session.transaction.process_request_body();
        session.interrupted = session.transaction.intervention().is_some();
        session.update_timeout();
        session
    }

    /// 读取请求阶段的当前结果，响应阶段仍可继续执行。
    pub fn request_decision(&mut self) -> Result<Decision> {
        self.ensure_within_budget()?;
        Ok(self.decision())
    }

    /// 在同一个事务中执行响应头、响应体和日志阶段。
    pub fn inspect_response(&mut self, response: Response<'_>) -> Result<Decision> {
        self.ensure_within_budget()?;
        // `Engine::begin` 已校验请求阶段。响应阶段也必须在事务入口复核预算，
        // 防止直接调用 `Session::inspect_response` 绕过公共引擎接口的限制。
        ensure!(
            super::header_bytes(response.headers)? <= self.max_header_bytes,
            "WAF 响应头超过预算"
        );
        ensure!(
            response.body.len() <= self.max_body_bytes,
            "WAF 响应体超过预算"
        );
        if !self.interrupted {
            for header in response.headers {
                self.transaction
                    .add_response_header(header.name.as_bytes(), header.value.as_bytes());
            }
            self.transaction
                .process_response_headers(response.status, response.protocol);
            self.interrupted = self.transaction.intervention().is_some();
            self.update_timeout();
            self.ensure_within_budget()?;
            if !self.interrupted {
                self.transaction.append_response_body(response.body);
                self.transaction.process_response_body();
                self.interrupted = self.transaction.intervention().is_some();
                self.update_timeout();
                self.ensure_within_budget()?;
            }
        }
        Ok(self.finish())
    }

    /// 执行日志阶段并返回当前事务的最终决定。
    pub fn finish(&mut self) -> Decision {
        if !self.logged {
            self.transaction.process_logging();
            self.interrupted |= self.transaction.intervention().is_some();
            self.logged = true;
        }
        self.decision()
    }

    fn decision(&self) -> Decision {
        let findings = self
            .transaction
            .rule_messages()
            .iter()
            .take(super::MAX_FINDINGS)
            .map(finding)
            .collect::<Vec<_>>();
        if self.mode == crate::WafMode::Block && self.interrupted {
            Decision::Block(findings)
        } else if findings.is_empty() {
            Decision::Allow
        } else {
            Decision::Detect(findings)
        }
    }

    fn update_timeout(&mut self) {
        if Instant::now() >= self.deadline {
            self.timed_out = true;
            self.interrupted = true;
        }
    }

    fn ensure_within_budget(&mut self) -> Result<()> {
        self.update_timeout();
        if self.timed_out {
            bail!("WAF 检查超过 request_timeout_ms 预算")
        }
        Ok(())
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        // 错误或请求取消时仍执行日志阶段，避免丢失审计记录和集合清理。
        let _ = self.finish();
    }
}
