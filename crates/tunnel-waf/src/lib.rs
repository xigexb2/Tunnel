#![forbid(unsafe_code)]

//! 进程内 OWASP ModSecurity/CRS WAF。
//!
//! 规则、持久集合和事务都由同一个 Rust 主进程持有。每个请求只创建一个
//! 短生命周期事务，策略替换通过上层的原子 `Arc` 完成，不依赖外部 worker。

use anyhow::{Context, Result, ensure};
use modsecurity::{ModSecurity, RuleMessage, Rules, RulesBuilder};
// 直接声明 PCRE2 依赖，确保最终 server 链接时保留正则引擎的原生库。
use pcre2_sys as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc, time::Duration};

mod transaction;
pub use transaction::Session;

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

/// 通过管理接口传输的 WAF 策略。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WafPolicy {
    pub mode: WafMode,
    pub limits: Limits,
    /// SecLang 文本，可包含 CRS 的绝对路径 Include 指令。
    pub seclang: String,
}

/// WAF 策略的持久运行开关。
///
/// `enabled` 控制未设置路由覆盖的公网 HTTP 路由，
/// `management_enabled` 控制服务端管理台。规则本身仍由 `policy` 共享，
/// 这样可以在不重新编译规则的情况下切换两个入口范围。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WafRuntimePolicy {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub management_enabled: bool,
    #[serde(flatten)]
    pub policy: WafPolicy,
}

fn default_enabled() -> bool {
    true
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

/// 供 WAF 检查的 HTTP 请求。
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

/// 主进程内的 ModSecurity 引擎和不可变规则集。
#[derive(Clone)]
pub struct Engine {
    policy: WafPolicy,
    policy_digest: String,
    modsecurity: Arc<ModSecurity>,
    rules: Arc<Rules>,
}

const MAX_POLICY_BYTES: usize = 16 * 1024 * 1024;
const MAX_FINDINGS: usize = 256;
const MAX_EVIDENCE_CHARS: usize = 512;

impl Engine {
    /// 编译安全基线和调用方提供的完整 SecLang 规则。
    pub fn new(mode: WafMode, limits: Limits, seclang: String) -> Result<Self> {
        Self::new_inner(mode, limits, seclang, None)
    }

    /// 将持久集合绑定到服务端数据目录后编译策略。
    ///
    /// ModSecurity 的 `SecDataDir` 由规则属性传递给事务，首次使用
    /// `initcol` 时会在该目录创建共享集合文件。目录由服务端预先创建，
    /// 因此策略重载不会把集合写入进程当前工作目录。
    pub fn new_with_data_dir(
        mode: WafMode,
        limits: Limits,
        seclang: String,
        data_dir: &Path,
    ) -> Result<Self> {
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("创建 WAF 持久集合目录 {}", data_dir.display()))?;
        let data_dir = data_dir
            .canonicalize()
            .with_context(|| format!("解析 WAF 持久集合目录 {}", data_dir.display()))?;
        let path = data_dir
            .to_str()
            .context("WAF 持久集合目录必须使用 UTF-8 路径")?;
        ensure!(
            !path.contains(['\r', '\n', '"']),
            "WAF 持久集合目录包含 SecLang 不允许的字符"
        );
        Self::new_inner(mode, limits, seclang, Some(&data_dir))
    }

    fn new_inner(
        mode: WafMode,
        limits: Limits,
        seclang: String,
        data_dir: Option<&Path>,
    ) -> Result<Self> {
        limits.validate()?;
        ensure!(seclang.len() <= MAX_POLICY_BYTES, "WAF SecLang 策略过大");
        let mut builder = RulesBuilder::new();
        builder
            .load_with_ref(&baseline(&limits), "tunnel-waf-baseline.conf")
            .context("编译 WAF 安全基线失败")?;
        if !seclang.trim().is_empty() {
            builder
                .load_with_ref(&seclang, "tunnel-waf-policy.conf")
                .context("编译 WAF SecLang 策略失败")?;
        }
        // 管理策略的模式和资源预算必须覆盖 SecLang 中可能存在的旧设置。
        builder
            .load_with_ref(
                &enforced_settings(mode, &limits, data_dir),
                "tunnel-waf-enforced.conf",
            )
            .context("应用 WAF 运行时限制失败")?;
        let rules = Arc::new(builder.build());
        let policy = WafPolicy {
            mode,
            limits,
            seclang,
        };
        let policy_digest = digest_policy(&policy)?;
        Ok(Self {
            policy,
            policy_digest,
            modsecurity: Arc::new(ModSecurity::new()),
            rules,
        })
    }

    /// 在主进程内执行连接、请求头、请求体、响应头和响应体阶段。
    pub fn inspect(&self, request: Request<'_>) -> Result<Decision> {
        self.validate_request(&request)?;
        let mut session = self.begin_unchecked(&request);
        if let Some(response) = request.response {
            session.inspect_response(response)
        } else {
            Ok(session.finish())
        }
    }

    /// 创建一个跨请求和响应阶段共享的事务。
    pub fn begin(&self, request: &Request<'_>) -> Result<Session<'_>> {
        self.validate_request(request)?;
        Ok(self.begin_unchecked(request))
    }

    fn begin_unchecked(&self, request: &Request<'_>) -> Session<'_> {
        Session::new(self, request)
    }

    fn validate_request(&self, request: &Request<'_>) -> Result<()> {
        ensure!(
            request.body.len() <= self.policy.limits.max_body_bytes,
            "WAF 请求体超过预算"
        );
        ensure!(
            header_bytes(request.headers)? <= self.policy.limits.max_header_bytes,
            "WAF 请求头超过预算"
        );
        if let Some(response) = &request.response {
            ensure!(
                response.body.len() <= self.policy.limits.max_body_bytes,
                "WAF 响应体超过预算"
            );
            ensure!(
                header_bytes(response.headers)? <= self.policy.limits.max_header_bytes,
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

/// 固定主进程的请求和响应访问能力，避免策略缺少全阶段配置。
fn baseline(limits: &Limits) -> String {
    format!(
        "SecRequestBodyAccess On\nSecResponseBodyAccess On\nSecRequestBodyLimit {}\nSecRequestBodyLimitAction ProcessPartial\nSecResponseBodyLimit {}\nSecResponseBodyLimitAction ProcessPartial\n",
        limits.max_body_bytes, limits.max_body_bytes
    )
}

fn enforced_settings(mode: WafMode, limits: &Limits, data_dir: Option<&Path>) -> String {
    let engine = match mode {
        WafMode::Detect => "DetectionOnly",
        WafMode::Block => "On",
    };
    let mut settings = format!(
        "SecRuleEngine {engine}\nSecRequestBodyAccess On\nSecResponseBodyAccess On\nSecRequestBodyLimit {}\nSecRequestBodyLimitAction ProcessPartial\nSecResponseBodyLimit {}\nSecResponseBodyLimitAction ProcessPartial\n",
        limits.max_body_bytes, limits.max_body_bytes
    );
    if let Some(data_dir) = data_dir {
        let path = data_dir.to_string_lossy();
        settings.push_str("SecDataDir ");
        settings.push_str(&path);
        settings.push('\n');
    }
    settings
}

fn http_version(protocol: &str) -> &str {
    let version = protocol.strip_prefix("HTTP/").unwrap_or(protocol);
    if version.is_empty() { "1.1" } else { version }
}

/// 对外保持三个级别，避免把 ModSecurity 的内部数值暴露到管理协议。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Notice,
    Warning,
    Critical,
}

fn finding(message: &RuleMessage<'_>) -> Finding {
    let evidence = match (message.message(), message.data()) {
        (message, data) if !message.is_empty() && !data.is_empty() => {
            format!("{}: {}", cap_bytes(message), cap_bytes(data))
        }
        (message, _) if !message.is_empty() => cap_bytes(message),
        (_, data) if !data.is_empty() => cap_bytes(data),
        _ => "matched SecLang rule".to_owned(),
    };
    Finding {
        rule_id: message
            .rule_id()
            .map_or_else(|| "unknown".to_owned(), |id| id.to_string()),
        severity: severity(message.severity()),
        evidence,
    }
}

fn severity(value: Option<u8>) -> Severity {
    match value {
        Some(0..=2) => Severity::Critical,
        Some(3..=4) => Severity::Warning,
        Some(5..=u8::MAX) | None => Severity::Notice,
    }
}

fn cap_bytes(value: &[u8]) -> String {
    String::from_utf8_lossy(value)
        .chars()
        .take(MAX_EVIDENCE_CHARS)
        .collect()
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
