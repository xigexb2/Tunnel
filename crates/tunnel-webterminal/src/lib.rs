#![forbid(unsafe_code)]

//! 浏览器终端的票据、来源校验和帧预算。实际 SSH 转发由网关会话层实现。

use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use url::Url;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TerminalPolicy {
    pub allowed_origins: Vec<String>,
    pub max_frame_bytes: usize,
    pub idle_timeout_seconds: u64,
    pub allow_sftp: bool,
    pub allow_local_shell: bool,
}

impl Default for TerminalPolicy {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            max_frame_bytes: 64 * 1024,
            idle_timeout_seconds: 900,
            allow_sftp: false,
            allow_local_shell: false,
        }
    }
}

impl TerminalPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_frame_bytes >= 1024 && self.max_frame_bytes <= 1024 * 1024,
            "终端帧大小无效"
        );
        ensure!(
            (30..=86_400).contains(&self.idle_timeout_seconds),
            "终端空闲时间无效"
        );
        ensure!(!self.allow_local_shell, "本机 Shell 默认关闭");
        Ok(())
    }
    pub fn origin_allowed(&self, origin: &str) -> bool {
        self.allowed_origins.iter().any(|allowed| allowed == origin)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TerminalTicket {
    pub id: Uuid,
    pub subject: String,
    pub mapping: String,
    pub expires_at: i64,
    pub nonce: String,
    /// 票据绑定的浏览器来源，避免跨来源转移票据。
    #[serde(default)]
    pub origin: String,
    pub mac: String,
}

struct StoredTicket {
    subject: String,
    issued: Instant,
    consumed: bool,
}

pub struct TicketAuthority {
    secret: Vec<u8>,
    ttl: Duration,
    tickets: Mutex<HashMap<Uuid, StoredTicket>>,
}

const MAX_TICKETS: usize = 8_192;

impl TicketAuthority {
    pub fn new(secret: Vec<u8>, ttl: Duration) -> Result<Self> {
        ensure!(secret.len() >= 32, "终端票据密钥过短");
        ensure!(ttl <= Duration::from_secs(300), "终端票据有效期过长");
        Ok(Self {
            secret,
            ttl,
            tickets: Mutex::new(HashMap::new()),
        })
    }
    pub fn issue(
        &self,
        subject: &str,
        mapping: &str,
        unix_seconds: i64,
        now: Instant,
    ) -> TerminalTicket {
        self.issue_with_origin(subject, mapping, "", unix_seconds, now)
    }

    /// 为指定浏览器来源签发一次性票据。
    pub fn issue_with_origin(
        &self,
        subject: &str,
        mapping: &str,
        origin: &str,
        unix_seconds: i64,
        now: Instant,
    ) -> TerminalTicket {
        let id = Uuid::new_v4();
        let mut bytes = [0u8; 18];
        rand::rng().fill_bytes(&mut bytes);
        let nonce = URL_SAFE_NO_PAD.encode(bytes);
        let expires_at = unix_seconds + self.ttl.as_secs() as i64;
        let mac = URL_SAFE_NO_PAD.encode(
            self.mac_bytes(id, subject, mapping, origin, expires_at, &nonce)
                .finalize()
                .into_bytes(),
        );
        let ticket = TerminalTicket {
            id,
            subject: subject.into(),
            mapping: mapping.into(),
            expires_at,
            nonce,
            origin: origin.to_owned(),
            mac,
        };
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        tickets.retain(|_, ticket| ticket.issued + self.ttl >= now);
        while tickets.len() >= MAX_TICKETS {
            let Some(oldest) = tickets
                .iter()
                .min_by_key(|(_, ticket)| ticket.issued)
                .map(|(id, _)| *id)
            else {
                break;
            };
            tickets.remove(&oldest);
        }
        tickets.insert(
            id,
            StoredTicket {
                subject: subject.to_owned(),
                issued: now,
                consumed: false,
            },
        );
        ticket
    }
    pub fn consume(
        &self,
        ticket: &TerminalTicket,
        now: Instant,
        unix_seconds: i64,
    ) -> Result<(String, String)> {
        ensure!(
            unix_seconds >= ticket.expires_at - self.ttl.as_secs() as i64,
            "终端票据尚未生效"
        );
        ensure!(unix_seconds <= ticket.expires_at, "终端票据已过期");
        let mac = URL_SAFE_NO_PAD
            .decode(&ticket.mac)
            .map_err(|_| anyhow::anyhow!("终端票据签名编码无效"))?;
        self.mac_bytes(
            ticket.id,
            &ticket.subject,
            &ticket.mapping,
            &ticket.origin,
            ticket.expires_at,
            &ticket.nonce,
        )
        .verify_slice(&mac)
        .map_err(|_| anyhow::anyhow!("终端票据签名无效"))?;
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let stored = tickets
            .get_mut(&ticket.id)
            .ok_or_else(|| anyhow::anyhow!("终端票据不存在"))?;
        ensure!(
            !stored.consumed && stored.issued + self.ttl >= now,
            "终端票据已使用"
        );
        stored.consumed = true;
        Ok((ticket.subject.clone(), ticket.mapping.clone()))
    }
    /// 仅允许票据所属账号撤销票据，避免 UUID 泄漏造成跨账号撤销。
    pub fn revoke_for(&self, subject: &str, id: Uuid) -> bool {
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !tickets
            .get(&id)
            .is_some_and(|ticket| ticket.subject == subject)
        {
            return false;
        }
        tickets.remove(&id).is_some()
    }

    /// 由服务端后台任务撤销指定票据。
    pub fn revoke(&self, id: Uuid) -> bool {
        self.tickets
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&id)
            .is_some()
    }
    fn mac_bytes(
        &self,
        id: Uuid,
        subject: &str,
        mapping: &str,
        origin: &str,
        expires: i64,
        nonce: &str,
    ) -> HmacSha256 {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("已由构造函数校验终端票据密钥");
        for part in [
            id.as_bytes(),
            subject.as_bytes(),
            mapping.as_bytes(),
            origin.as_bytes(),
            &expires.to_be_bytes(),
            nonce.as_bytes(),
        ] {
            mac.update(part);
            mac.update(&[0]);
        }
        mac
    }
}

/// 校验浏览器 Origin 的严格语法并返回规范化文本。
pub fn normalize_origin(origin: &str) -> Result<String> {
    ensure!(origin.len() <= 512, "浏览器来源过长");
    let parsed = Url::parse(origin).map_err(|_| anyhow::anyhow!("浏览器来源无效"))?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "浏览器来源协议无效"
    );
    ensure!(parsed.host_str().is_some(), "浏览器来源缺少主机");
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "浏览器来源不能包含凭据"
    );
    ensure!(
        matches!(parsed.path(), "" | "/")
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "浏览器来源不能包含路径或查询参数"
    );
    let canonical = parsed.origin().ascii_serialization();
    ensure!(canonical == origin, "浏览器来源必须是 Origin 格式");
    Ok(canonical)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Input,
    Resize,
    Output,
    Close,
}

#[derive(Clone, Debug)]
pub struct TerminalFrame {
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

impl TerminalFrame {
    pub fn validate(&self, policy: &TerminalPolicy) -> Result<()> {
        policy.validate()?;
        ensure!(
            self.payload.len() <= policy.max_frame_bytes,
            "终端帧超过预算"
        );
        Ok(())
    }
}

pub fn sanitize_sftp_path(path: &str) -> Result<String> {
    ensure!(
        !path.is_empty() && path.len() <= 4096 && !path.as_bytes().contains(&0),
        "SFTP 路径无效"
    );
    ensure!(
        !path.starts_with('/') && !path.contains('\\'),
        "SFTP 路径必须是相对路径"
    );
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                ensure!(!parts.is_empty(), "SFTP 路径越界");
                parts.pop();
            }
            value => {
                ensure!(
                    value != ".." && !value.contains('\n') && !value.contains('\r'),
                    "SFTP 路径片段无效"
                );
                parts.push(value);
            }
        }
    }
    ensure!(!parts.is_empty(), "SFTP 路径为空");
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::{TicketAuthority, sanitize_sftp_path};
    use std::time::{Duration, Instant};

    #[test]
    fn normalizes_relative_path() {
        assert_eq!(sanitize_sftp_path("a/./b/../c").unwrap(), "a/c");
    }

    #[test]
    fn rejects_escape_and_absolute_path() {
        assert!(sanitize_sftp_path("../../etc").is_err());
        assert!(sanitize_sftp_path("/etc/passwd").is_err());
    }

    #[test]
    fn binds_ticket_to_origin() {
        let authority = TicketAuthority::new(vec![7; 32], Duration::from_secs(60)).unwrap();
        let now = Instant::now();
        let mut ticket =
            authority.issue_with_origin("alice", "/demo", "https://console.example", 10, now);
        ticket.origin = String::from("https://attacker.example");
        assert!(authority.consume(&ticket, now, 10).is_err());
    }

    #[test]
    fn rejects_non_origin_urls() {
        assert!(super::normalize_origin("https://console.example/path").is_err());
        assert!(super::normalize_origin("https://user:pass@console.example").is_err());
        assert_eq!(
            super::normalize_origin("https://console.example").unwrap(),
            "https://console.example"
        );
    }
}
