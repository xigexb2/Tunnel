#![forbid(unsafe_code)]

//! 已终止 HTTP/HTTPS 入口使用的纯 Rust Coraza WAF。
//!
//! 策略使用 ModSecurity SecLang 编写，规则编译和请求阶段执行均由
//! `coraza-rs` 完成。worker 进程只负责隔离执行，不包含 Go、cgo 或 FFI。

use anyhow::{Context, Result, ensure};
use coraza::{
    Waf,
    audit_log::MatchedRule,
    seclang::Parser,
    types::{RuleEngineStatus, RuleSeverity},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};

mod worker;
pub use worker::{
    WorkerClient, WorkerCommand, WorkerDecision, WorkerReply, WorkerRequest, WorkerResponse,
    WorkerServer,
};

/// WAF 的运行模式。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum WafMode {
    /// 记录匹配结果但不执行阻断动作。
    Detect,
    /// 执行 SecLang 的阻断动作。
    Block,
}

/// WAF 运行时资源上限。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Limits {
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    pub request_timeout_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 64 * 1024,
            max_body_bytes: 2 * 1024 * 1024,
            request_timeout_ms: 10_000,
        }
    }
}

impl Limits {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1024..=1024 * 1024).contains(&self.max_header_bytes),
            "WAF 请求头预算无效"
        );
        ensure!(
            (1..=64 * 1024 * 1024).contains(&self.max_body_bytes),
            "WAF 请求体预算无效"
        );
        ensure!(
            (100..=120_000).contains(&self.request_timeout_ms),
            "WAF 超时预算无效"
        );
        Ok(())
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.request_timeout_ms)
    }
}

/// 通过管理接口和 worker 协议传输的 WAF 策略。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WafPolicy {
    pub mode: WafMode,
    pub limits: Limits,
    /// SecLang 文本，可包含 CRS 的绝对路径 Include 指令。
    pub seclang: String,
}

/// HTTP 头部字段。保留重复字段，避免破坏 Cookie 和安全策略语义。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// 供 WAF 检查的 HTTP 响应。
#[derive(Clone, Debug)]
pub struct Response<'a> {
    pub status: u16,
    pub protocol: &'a str,
    pub headers: &'a [Header],
    pub body: &'a [u8],
}

/// 供 WAF 检查的已终止 HTTP 请求。
#[derive(Clone, Debug)]
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub protocol: &'a str,
    pub headers: &'a [Header],
    pub body: &'a [u8],
    pub remote_addr: Option<&'a str>,
    pub remote_port: Option<u16>,
    pub server_addr: Option<&'a str>,
    pub server_port: Option<u16>,
    pub response: Option<Response<'a>>,
}

/// 一个 SecLang 规则匹配结果的有界摘要。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub evidence: String,
}

/// 对请求的最终处理结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Detect(Vec<Finding>),
    Block(Vec<Finding>),
}

/// 纯 Rust Coraza WAF 实例。
#[derive(Clone)]
pub struct Engine {
    policy: WafPolicy,
    policy_digest: String,
    waf: Arc<Waf>,
}

/// 单次策略文本的最大大小，防止通过管理接口放大编译资源占用。
const MAX_POLICY_BYTES: usize = 16 * 1024 * 1024;
/// 单个策略允许编译的最大规则数，覆盖 CRS 同时保持有界。
const MAX_RULES: usize = 64 * 1024;
/// 返回给网关和日志的最大匹配数量。
const MAX_FINDINGS: usize = 256;
/// 返回给调用方的单条证据最大字符数。
const MAX_EVIDENCE_CHARS: usize = 512;
/// 让已终止的 HTTP 入口在响应阶段始终检查有界响应体，不依赖 MIME 白名单。
const FORCE_RESPONSE_BODY_RULE: &str =
    r#"SecAction "id:2147483000,phase:3,pass,nolog,ctl:forceResponseBodyVariable=On""#;

impl Engine {
    /// 编译推荐安全基线和调用方提供的 SecLang 规则。
    pub fn new(mode: WafMode, limits: Limits, seclang: String) -> Result<Self> {
        limits.validate()?;
        ensure!(seclang.len() <= MAX_POLICY_BYTES, "WAF SecLang 策略过大");
        let mut parser = Parser::new().with_rule_limit(MAX_RULES);
        parser
            .from_string(coraza::seclang::RECOMMENDED_CONF)
            .context("编译 Coraza 推荐安全基线失败")?;
        if !seclang.trim().is_empty() {
            parser
                .from_string(&seclang)
                .context("编译 WAF SecLang 策略失败")?;
        }
        parser
            .from_string(FORCE_RESPONSE_BODY_RULE)
            .context("编译 WAF 响应体保护规则失败")?;
        validate_parser(&parser)?;
        let config = parser.config_mut();
        config.rule_engine = match mode {
            WafMode::Detect => RuleEngineStatus::DetectionOnly,
            WafMode::Block => RuleEngineStatus::On,
        };
        config.request_body_access = true;
        config.request_body_limit =
            i64::try_from(limits.max_body_bytes).context("WAF 请求体预算超出 Coraza 支持范围")?;
        config.max_request_body_limit = config.request_body_limit;
        let configured_memory_limit = config.request_body_in_memory_limit;
        config.request_body_in_memory_limit = if configured_memory_limit > 0 {
            configured_memory_limit.min(config.request_body_limit)
        } else {
            config.request_body_limit
        };
        config.response_body_access = true;
        config.response_body_limit =
            i64::try_from(limits.max_body_bytes).context("WAF 响应体预算超出 Coraza 支持范围")?;
        config.max_response_body_limit = config.response_body_limit;
        let waf = parser.into_waf().context("构造 Coraza WAF 失败")?;
        let policy = WafPolicy {
            mode,
            limits,
            seclang,
        };
        let policy_digest = digest_policy(&policy)?;
        Ok(Self {
            policy,
            policy_digest,
            waf: Arc::new(waf),
        })
    }

    /// 检查一条请求。事务在返回前完成清理，避免上传临时文件和 body 缓冲泄漏。
    pub fn inspect(&self, request: Request<'_>) -> Result<Decision> {
        self.validate_request(&request)?;
        let mut transaction = self.waf.new_transaction();
        transaction.process_uri(request.path.as_bytes(), request.method, request.protocol);
        if let Some(value) = request.remote_addr {
            transaction.set_remote_addr(value);
        }
        if let Some(value) = request.remote_port {
            transaction.set_remote_port(value);
        }
        if let Some(value) = request.server_addr {
            transaction.set_server_addr(value);
        }
        if let Some(value) = request.server_port {
            transaction.set_server_port(value);
        }
        for header in request.headers {
            transaction.add_request_header(&header.name, header.value.as_bytes());
        }
        let mut interruption = transaction.process_request_headers();
        if interruption.is_none() {
            interruption = transaction.process_request_body(request.body);
        }
        if interruption.is_none()
            && let Some(response) = request.response
        {
            for header in response.headers {
                transaction.add_response_header(&header.name, header.value.as_bytes());
            }
            interruption = transaction.process_response_headers(response.status, response.protocol);
            if interruption.is_none() {
                interruption = transaction.process_response_body(response.body);
            }
        }
        let findings = transaction
            .matched_rules()
            .iter()
            .take(MAX_FINDINGS)
            .map(finding)
            .collect::<Vec<_>>();
        transaction.finish().context("Coraza WAF 事务清理失败")?;
        if findings.is_empty() {
            return Ok(Decision::Allow);
        }
        if self.policy.mode == WafMode::Block && interruption.is_some() {
            Ok(Decision::Block(findings))
        } else {
            Ok(Decision::Detect(findings))
        }
    }

    fn validate_request(&self, request: &Request<'_>) -> Result<()> {
        ensure!(
            request.body.len() <= self.policy.limits.max_body_bytes,
            "WAF 请求体超过预算"
        );
        let request_header_bytes = header_bytes(request.headers)?;
        ensure!(
            request_header_bytes <= self.policy.limits.max_header_bytes,
            "WAF 请求头超过预算"
        );
        if let Some(response) = &request.response {
            ensure!(
                response.body.len() <= self.policy.limits.max_body_bytes,
                "WAF 响应体超过预算"
            );
            let response_header_bytes = header_bytes(response.headers)?;
            ensure!(
                response_header_bytes <= self.policy.limits.max_header_bytes,
                "WAF 响应头超过预算"
            );
        }
        Ok(())
    }

    pub fn mode(&self) -> WafMode {
        self.policy.mode
    }

    pub fn limits(&self) -> &Limits {
        &self.policy.limits
    }

    pub fn seclang(&self) -> &str {
        &self.policy.seclang
    }

    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    pub fn policy(&self) -> WafPolicy {
        self.policy.clone()
    }
}

/// 对外保持三个级别，避免把 Coraza 的内部数值暴露到管理协议。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Notice,
    Warning,
    Critical,
}

fn finding(rule: &MatchedRule) -> Finding {
    let evidence = match (rule.message(), rule.data()) {
        (message, data) if !message.is_empty() && !data.is_empty() => {
            format!("{}: {}", cap(message), cap(data))
        }
        (message, _) if !message.is_empty() => cap(message),
        (_, data) if !data.is_empty() => cap(data),
        _ => "matched SecLang rule".to_owned(),
    };
    Finding {
        rule_id: rule.rule_id().to_string(),
        severity: severity(rule.severity()),
        evidence,
    }
}

fn severity(value: Option<RuleSeverity>) -> Severity {
    match value {
        Some(RuleSeverity::Emergency | RuleSeverity::Alert | RuleSeverity::Critical) => {
            Severity::Critical
        }
        Some(RuleSeverity::Error | RuleSeverity::Warning) => Severity::Warning,
        Some(RuleSeverity::Notice | RuleSeverity::Info | RuleSeverity::Debug) | None => {
            Severity::Notice
        }
    }
}

fn cap(value: &str) -> String {
    value.chars().take(MAX_EVIDENCE_CHARS).collect()
}

fn header_bytes(headers: &[Header]) -> Result<usize> {
    headers
        .iter()
        .try_fold(0usize, |total, header| {
            total
                .checked_add(header.name.len())
                .and_then(|value| value.checked_add(header.value.len()))
                .and_then(|value| value.checked_add(4))
        })
        .ok_or_else(|| anyhow::anyhow!("WAF 请求头预算计算溢出"))
}

fn digest_policy(policy: &WafPolicy) -> Result<String> {
    let bytes = serde_json::to_vec(policy).context("编码 WAF 策略摘要失败")?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn validate_parser(parser: &Parser) -> Result<()> {
    ensure!(
        parser.skipped().is_empty(),
        "WAF SecLang 存在未加载指令：{:?}",
        parser.skipped()
    );
    let unsupported = parser
        .warnings()
        .iter()
        .filter(|warning| warning.contains("initcol") || warning.contains("expirevar"))
        .collect::<Vec<_>>();
    ensure!(
        unsupported.is_empty(),
        "WAF SecLang 使用了当前未实现的持久化动作：{:?}",
        unsupported
    );
    for warning in parser.warnings() {
        tracing::warn!(warning = %warning, "WAF SecLang 规则已加载但存在行为告警");
    }
    Ok(())
}
