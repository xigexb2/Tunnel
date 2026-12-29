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
    pub(crate) transaction: ModSecurityTransaction<'a>,
    pub(crate) sources: &'a crate::audit::Sources,
    mode: crate::WafMode,
    max_header_bytes: usize,
    max_body_bytes: usize,
    deadline: Instant,
    timed_out: bool,
    interrupted: bool,
    logged: bool,
    aborted: bool,
}

impl<'a> Session<'a> {
    /// 创建事务并完整执行连接、URI、请求头和请求体阶段。
    pub(crate) fn new(engine: &'a Engine, request: &Request<'_>) -> Result<Self> {
        let version = super::http_version(request.protocol)?;
        let mut transaction = ModSecurityTransaction::new(&engine.modsecurity, &engine.rules, None);
        transaction.process_connection(
            request.remote_addr.unwrap_or("0.0.0.0"),
            request.remote_port.unwrap_or(0),
            request.server_addr.unwrap_or("0.0.0.0"),
            request.server_port.unwrap_or(0),
        );
        let mut session = Self {
            transaction,
            sources: &engine.sources,
            mode: engine.policy.mode,
            max_header_bytes: engine.policy.limits.max_header_bytes,
            max_body_bytes: engine.policy.limits.max_body_bytes,
            deadline: Instant::now()
                + Duration::from_millis(engine.policy.limits.request_timeout_ms),
            timed_out: false,
            interrupted: false,
            logged: false,
            aborted: false,
        };
        session.interrupted = session.transaction.intervention().is_some();
        session.update_timeout();
        if session.interrupted || session.timed_out {
            return Ok(session);
        }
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
            return Ok(session);
        }
        session.transaction.append_request_body(request.body);
        session.transaction.process_request_body();
        session.interrupted = session.transaction.intervention().is_some();
        session.update_timeout();
        Ok(session)
    }

    /// 读取请求阶段的当前结果，响应阶段仍可继续执行。
    pub fn request_decision(&mut self) -> Result<Decision> {
        if let Err(error) = self.ensure_within_budget() {
            self.aborted = true;
            return Err(error);
        }
        Ok(self.decision())
    }

    /// 在同一个事务中执行响应头、响应体和日志阶段。
    ///
    /// 响应体必须已经由调用方按预算完整收集。此接口不会把响应体拆成
    /// 多个异步块，也不会在 ModSecurity 同步执行期间取消事务。
    pub fn inspect_response(&mut self, response: Response<'_>) -> Result<Decision> {
        if let Err(error) = self.ensure_within_budget() {
            self.aborted = true;
            return Err(error);
        }
        // `Engine::begin` 已校验请求阶段。响应阶段也必须在事务入口复核预算，
        // 防止直接调用 `Session::inspect_response` 绕过公共引擎接口的限制。
        if let Err(error) = self.validate_response(&response) {
            self.aborted = true;
            return Err(error);
        }
        if !self.interrupted {
            let protocol = match super::response_protocol(response.protocol) {
                Ok(protocol) => protocol,
                Err(error) => {
                    self.aborted = true;
                    return Err(error);
                }
            };
            for header in response.headers {
                self.transaction
                    .add_response_header(header.name.as_bytes(), header.value.as_bytes());
            }
            self.transaction
                .process_response_headers(response.status, protocol);
            self.interrupted = self.transaction.intervention().is_some();
            self.update_timeout();
            if let Err(error) = self.ensure_within_budget() {
                self.aborted = true;
                return Err(error);
            }
            if !self.interrupted {
                self.transaction.append_response_body(response.body);
                self.transaction.process_response_body();
                self.interrupted = self.transaction.intervention().is_some();
                self.update_timeout();
                if let Err(error) = self.ensure_within_budget() {
                    self.aborted = true;
                    return Err(error);
                }
            }
        }
        self.finish_checked()
    }

    /// 执行日志阶段并返回当前事务的最终决定。
    ///
    /// 该方法会同步执行 SecLang 日志阶段。异步调用方必须把它放在
    /// `block_in_place` 或专用阻塞线程中执行。事务析构不会隐式调用本方法，
    /// 这样取消或回源失败时不会阻塞 Tokio 工作线程。
    pub fn finish(&mut self) -> Decision {
        if !self.logged {
            self.update_timeout();
            // 超时后不再启动新的同步规则阶段，避免错误路径在异步执行器线程
            // 上追加不可取消的日志计算。事务析构仍会清理上传文件和集合句柄。
            if !self.timed_out && !self.aborted {
                self.transaction.process_logging();
                self.interrupted |= self.transaction.intervention().is_some();
                self.update_timeout();
            }
            self.logged = true;
        }
        self.decision()
    }

    /// 在需要错误语义的入口执行日志阶段，并把超时作为失败返回。
    ///
    /// `finish` 保留无错误的历史接口供已经完成预算检查的调用方使用。
    /// 直接调用 `Engine::inspect` 时必须使用本方法，避免超时被误当成普通
    /// 的阻断或检测结果。
    pub fn finish_checked(&mut self) -> Result<Decision> {
        self.ensure_within_budget()?;
        let decision = self.finish();
        self.ensure_within_budget()?;
        Ok(decision)
    }

    /// 放弃事务并跳过日志阶段。
    ///
    /// 用于请求取消、回源失败等不应再启动同步规则阶段的路径。调用方仍
    /// 需要让事务自然析构，以释放 ModSecurity 的临时文件和集合句柄。
    pub fn abort(&mut self) {
        self.aborted = true;
        self.logged = true;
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

    fn validate_response(&self, response: &Response<'_>) -> Result<()> {
        ensure!((100..=999).contains(&response.status), "WAF 响应状态码无效");
        super::response_protocol(response.protocol)?;
        ensure!(
            super::validate_headers(response.headers, "响应")? <= self.max_header_bytes,
            "WAF 响应头超过预算"
        );
        ensure!(
            response.body.len() <= self.max_body_bytes,
            "WAF 响应体超过预算"
        );
        Ok(())
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        // 事务析构只释放 ModSecurity 资源，不再隐式执行同步日志阶段。
        // 调用方应在可阻塞上下文显式调用 finish，需要放弃事务时可调用 abort。
        self.aborted = true;
        self.logged = true;
    }
}
