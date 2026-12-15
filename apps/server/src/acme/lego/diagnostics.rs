//! 消费 lego 的签发事件，仅向上层交付固定状态码。原始输出不进入日志、数据库或错误。

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    process::{ChildStderr, ChildStdout},
};
use tunnel_storage::DomainAcmeLog;

/// 长行丢弃到下一处分隔符，避免异常响应无限制占用内存或阻塞子进程。
const MAX_LINE: usize = 16 * 1024;
/// 一个订单最多包含主域名和 99 个附加域名。
const MAX_CHALLENGES: usize = 100;

/// 仅标记权威机构明确拒绝恢复的账户，不将原始错误带出读取任务。
#[derive(Default)]
pub(super) struct Outcome {
    pub(super) account_absent: bool,
}

/// lego v5.8.2 的结构化事件位于标准输出，同时持续排空标准错误。
pub(super) async fn read(
    stdout: ChildStdout,
    stderr: ChildStderr,
    diagnostics: Arc<Mutex<DomainAcmeLog>>,
) -> Outcome {
    let mut stdout = Lines::new(stdout);
    let mut stderr = Lines::new(stderr);
    let mut progress = Progress::default();
    while !stdout.closed || !stderr.closed {
        let line = tokio::select! {
            line = stdout.next(), if !stdout.closed => line,
            line = stderr.next(), if !stderr.closed => line,
        };
        if let Some(line) = line {
            progress.consume(&line, &diagnostics);
        }
    }
    let mut log = lock(&diagnostics);
    // 正常退出前还不能断言清理成功。只让准备和清理一一对应的任务保持待确认。
    if log.provider != "http01"
        && log.cleanup != "failed"
        && (stdout.incomplete
            || stderr.incomplete
            || progress.incomplete
            || progress.attempts.len() > log.domain_count.max(0) as usize
            || progress.attempts.values().any(|cleaned| !cleaned)
            || (log.cleanup == "pending" && progress.attempts.is_empty()))
    {
        log.cleanup = "unconfirmed".into();
    }
    Outcome {
        account_absent: progress.account_absent
            && !stdout.incomplete
            && !stderr.incomplete
            && !progress.incomplete
            && progress.attempts.is_empty(),
    }
}

/// 两条管道各自保留半行，另一条流先就绪时取消读取不会遗失已消费的字节。
struct Lines<R> {
    input: BufReader<R>,
    partial: Vec<u8>,
    skipping: bool,
    incomplete: bool,
    closed: bool,
}

impl<R: AsyncRead + Unpin> Lines<R> {
    fn new(input: R) -> Self {
        Self {
            input: BufReader::new(input),
            partial: Vec::new(),
            skipping: false,
            incomplete: false,
            closed: false,
        }
    }

    /// 不使用无长度上限的 read_line，读取错误或截断的事件不得作为清理成功依据。
    async fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            let buffer = match self.input.fill_buf().await {
                Ok(buffer) if !buffer.is_empty() => buffer,
                result => {
                    self.closed = true;
                    self.incomplete |= result.is_err();
                    return (!self.partial.is_empty()).then(|| std::mem::take(&mut self.partial));
                }
            };
            let end = buffer.iter().position(|&b| b == b'\n');
            let count = end.unwrap_or(buffer.len());
            if self.partial.len() + count > MAX_LINE {
                self.incomplete = true;
                self.skipping = true;
                self.partial.clear();
            }
            if !self.skipping {
                self.partial.extend_from_slice(&buffer[..count]);
            }
            self.input.consume(count + usize::from(end.is_some()));
            if end.is_some() {
                if !self.skipping {
                    return Some(std::mem::take(&mut self.partial));
                }
                self.skipping = false;
            }
        }
    }
}

/// 只读取判定所需字段，事件本身在本次处理结束后立即释放。
#[derive(Deserialize, Default)]
#[serde(default)]
struct Event {
    msg: String,
    level: String,
    domain: String,
    error: String,
}

impl Event {
    /// 按 lego 的问题详情字段读取 ACME 错误类型，忽略可包含任意文字的错误描述。
    fn account_absent(&self) -> bool {
        let mut fields = self.error.splitn(5, " :: ");
        fields.next().is_some_and(|head| {
            head.starts_with("registration: resolve account by key:")
                && head.ends_with("acme: error: 400")
        }) && fields.next() == Some("POST")
            && fields.next().is_some_and(|url| !url.is_empty())
            && fields.next() == Some("urn:ietf:params:acme:error:accountDoesNotExist")
            && fields.next().is_some()
    }
}

#[derive(Default)]
struct Progress {
    /// 用摘要配对准备和清理，保留通配符与根域的区别，不保留原始域名。
    attempts: HashMap<[u8; 32], bool>,
    incomplete: bool,
    account_absent: bool,
}

impl Progress {
    /// 结构化输出只根据顶层消息更新状态，忽略供应商错误内容中夹带的阶段提示。
    fn consume(&mut self, line: &[u8], diagnostics: &Mutex<DomainAcmeLog>) {
        let Ok(text) = std::str::from_utf8(line) else {
            self.incomplete = true;
            return;
        };
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        if text.starts_with('{') {
            match serde_json::from_str::<Event>(text) {
                Ok(event) => {
                    // 只接受 lego 注册恢复步骤的最终错误。普通网络故障及 DNS 服务商错误不能重置账户。
                    if event.level == "ERROR" && event.msg == "Error" {
                        self.account_absent = event.account_absent();
                    }
                    let error = event
                        .level
                        .eq_ignore_ascii_case("error")
                        .then_some(event.error.as_str());
                    self.event(&event.msg, &event.domain, error, diagnostics);
                }
                Err(_) => self.incomplete = true,
            }
        } else {
            // 标准错误可能只有单行失败描述，文本事件仍要求明确的消息起始位置。
            let (message, rest) = text
                .split_once("msg=\"")
                .and_then(|(_, tail)| tail.split_once('"'))
                .or_else(|| text.split_once(" domain=").map(|(msg, _)| (msg, text)))
                .unwrap_or((text, ""));
            let domain = rest
                .split_ascii_whitespace()
                .find_map(|item| item.strip_prefix("domain="))
                .unwrap_or_default()
                .trim_matches('"');
            self.event(message, domain, Some(text), diagnostics);
        }
    }

    fn event(
        &mut self,
        message: &str,
        domain: &str,
        error: Option<&str>,
        diagnostics: &Mutex<DomainAcmeLog>,
    ) {
        let mut log = lock(diagnostics);
        let dns = log.provider != "http01";
        match message {
            "dns01: preparing to solve the challenge." if dns => {
                self.challenge(domain, false);
                log.stage = "challenge".into();
                if log.cleanup != "failed" {
                    log.cleanup = "pending".into();
                }
            }
            "dns01: cleaning DNS-01 challenge." if dns => self.challenge(domain, true),
            "Cleaning up failed." if dns => {
                log.cleanup = "failed".into();
                log.reason.get_or_insert_with(|| "dns_cleanup".into());
            }
            "dns01: trying to solve the challenge." | "http01: Trying to solve HTTP-01." => {
                if dns && self.attempts.is_empty() {
                    self.incomplete = true;
                }
                log.stage = "challenge".into();
            }
            "dns01: waiting for record propagation"
            | "dns01: waiting for record propagation."
            | "dns01: the active propagation check is disabled, waiting for the propagation instead." =>
            {
                if dns && self.attempts.is_empty() {
                    self.incomplete = true;
                }
                log.stage = "propagation".into();
            }
            "The server validated our request."
            | "Authorization is already valid; skipping the challenge." => {
                log.stage = "validation".into();
            }
            "Validations succeeded; requesting certificates."
            | "Waiting for certificates."
            | "Server responded with a certificate." => log.stage = "download".into(),
            _ => {
                if let Some((stage, reason)) = error.and_then(classify) {
                    if dns
                        && self.attempts.is_empty()
                        && matches!(reason, "dns_present" | "dns_propagation")
                    {
                        self.incomplete = true;
                    }
                    if let Some(stage) = stage {
                        log.stage = stage.into();
                    }
                    log.reason = Some(reason.into());
                }
            }
        }
    }

    /// lego 在真正调用清理前记录开始事件，随后若失败会单独记录警告。
    /// 已复用的授权和跳过的重复令牌没有准备事件，不能按订单域名数要求清理。
    fn challenge(&mut self, domain: &str, cleanup: bool) {
        if domain.is_empty() || domain.len() > 253 {
            self.incomplete = true;
            return;
        }
        let digest: [u8; 32] = Sha256::digest(domain.as_bytes()).into();
        if cleanup {
            match self.attempts.get_mut(&digest) {
                Some(done) if !*done => *done = true,
                _ => self.incomplete = true,
            }
        } else if self.attempts.len() >= MAX_CHALLENGES
            || self.attempts.insert(digest, false).is_some()
        {
            self.incomplete = true;
        }
    }
}

/// 只归类已知错误，未知原因交给签发任务按退出结果汇总。
fn classify(text: &str) -> Option<(Option<&'static str>, &'static str)> {
    let error = text.to_ascii_lowercase();
    let item = if error.contains("dns01: error presenting token") {
        (Some("challenge"), "dns_present")
    } else if error.contains("dns01: time limit exceeded")
        || error.contains("propagation: time limit exceeded")
    {
        (Some("propagation"), "dns_propagation")
    } else if error.contains("http01: error presenting token") {
        (Some("challenge"), "http_challenge")
    } else if error.contains("acme:error:ratelimited") || error.contains("acme: error: 429") {
        (None, "acme_rate_limited")
    } else if error.contains("acme:error:caa") {
        (Some("validation"), "acme_caa")
    } else if error.contains("acme:error:externalaccountrequired")
        || error.contains("external account binding")
        || error.contains("zerossl: generate eab")
    {
        (Some("order"), "acme_eab")
    } else if error.contains("acme:error:rejectedidentifier") {
        (None, "acme_rejected")
    } else if error.contains("acme:error:unauthorized") {
        (Some("validation"), "acme_unauthorized")
    } else if error.contains("acme:error:connection") {
        (Some("validation"), "acme_connection")
    } else {
        return None;
    };
    Some(item)
}

/// 诊断不影响签发流程，锁只保护内存中的短状态更新。
fn lock(diagnostics: &Mutex<DomainAcmeLog>) -> MutexGuard<'_, DomainAcmeLog> {
    diagnostics.lock().unwrap_or_else(PoisonError::into_inner)
}
