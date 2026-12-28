#![forbid(unsafe_code)]

//! 端口敲门和 Guard 的无状态安全核心，网络规则由调用方负责落地。

use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

mod quota;
pub use quota::SourceQuota;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum GuardAction {
    Observe,
    Challenge,
    Ban,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GuardRule {
    pub name: String,
    pub threshold: u32,
    pub window_seconds: u64,
    pub ban_seconds: u64,
    pub action: GuardAction,
}

impl GuardRule {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.is_empty() && self.name.len() <= 64,
            "Guard 规则名称无效"
        );
        ensure!(
            (1..=100_000).contains(&self.threshold),
            "Guard 计数阈值无效"
        );
        ensure!(
            (1..=86_400).contains(&self.window_seconds),
            "Guard 时间窗口无效"
        );
        ensure!(self.ban_seconds <= 7 * 86_400, "Guard 封禁时间过长");
        if self.action == GuardAction::Ban {
            ensure!(self.ban_seconds > 0, "Guard 封禁时间必须大于零");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SourceKey(String);

impl SourceKey {
    pub fn from_ip(ip: IpAddr, aggregate_v6_64: bool) -> Self {
        let value = match ip {
            IpAddr::V4(value) => value.to_string(),
            IpAddr::V6(value) if aggregate_v6_64 => {
                let segments = value.segments();
                Ipv6Addr::new(
                    segments[0],
                    segments[1],
                    segments[2],
                    segments[3],
                    0,
                    0,
                    0,
                    0,
                )
                .to_string()
            }
            IpAddr::V6(value) => value.to_string(),
        };
        Self(value)
    }
}

#[derive(Default)]
pub struct Guard {
    entries: Mutex<HashMap<(String, SourceKey), Counter>>,
}

const MAX_GUARD_ENTRIES: usize = 65_536;

struct Counter {
    started: Instant,
    hits: u32,
    banned_until: Option<Instant>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardDecision {
    Allow,
    Observe,
    Challenge,
    Ban { until: Instant },
}

impl Guard {
    pub fn inspect(
        &self,
        rule: &GuardRule,
        source: IpAddr,
        aggregate_v6_64: bool,
        now: Instant,
    ) -> Result<GuardDecision> {
        rule.validate()?;
        let key = (
            rule.name.clone(),
            SourceKey::from_ip(source, aggregate_v6_64),
        );
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if entries.len() >= MAX_GUARD_ENTRIES {
            cleanup_entries(&mut entries, now, MAX_GUARD_ENTRIES);
        }
        let counter = entries.entry(key).or_insert(Counter {
            started: now,
            hits: 0,
            banned_until: None,
        });
        if let Some(until) = counter.banned_until.filter(|until| *until > now) {
            return Ok(GuardDecision::Ban { until });
        }
        if counter.started + Duration::from_secs(rule.window_seconds) <= now {
            counter.started = now;
            counter.hits = 0;
            counter.banned_until = None;
        }
        counter.hits = counter.hits.saturating_add(1);
        if counter.hits < rule.threshold {
            return Ok(match rule.action {
                GuardAction::Observe => GuardDecision::Observe,
                GuardAction::Challenge => GuardDecision::Challenge,
                GuardAction::Ban => GuardDecision::Allow,
            });
        }
        match rule.action {
            GuardAction::Observe => Ok(GuardDecision::Observe),
            GuardAction::Challenge => Ok(GuardDecision::Challenge),
            GuardAction::Ban => {
                let until = now + Duration::from_secs(rule.ban_seconds);
                counter.banned_until = Some(until);
                Ok(GuardDecision::Ban { until })
            }
        }
    }

    pub fn cleanup(&self, now: Instant, max_entries: usize) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        cleanup_entries(&mut entries, now, max_entries);
    }
}

fn cleanup_entries(
    entries: &mut HashMap<(String, SourceKey), Counter>,
    now: Instant,
    max_entries: usize,
) {
    entries.retain(|_, counter| {
        counter.banned_until.is_some_and(|until| until > now)
            || counter.started + Duration::from_secs(86_400) > now
    });
    while entries.len() > max_entries {
        let Some(key) = entries.keys().next().cloned() else {
            break;
        };
        entries.remove(&key);
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct KnockRequest {
    pub service: String,
    pub issued_at: i64,
    pub nonce: String,
    pub proof: String,
}

#[derive(Clone, Debug)]
pub struct KnockConfig {
    pub service: String,
    pub secret: Vec<u8>,
    pub window: Duration,
    pub lease: Duration,
}

pub struct KnockService {
    config: KnockConfig,
    used: Mutex<HashMap<String, (Instant, IpAddr)>>,
}

impl KnockService {
    pub fn new(config: KnockConfig) -> Result<Self> {
        ensure!(
            !config.service.is_empty() && config.secret.len() >= 16,
            "SPA 配置无效"
        );
        Ok(Self {
            config,
            used: Mutex::new(HashMap::new()),
        })
    }
    pub fn issue(&self, now: Instant, unix_seconds: i64, source: IpAddr) -> Result<KnockRequest> {
        let mut nonce_bytes = [0u8; 18];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let proof = self.sign(&nonce, unix_seconds);
        let mut used = self.used.lock().unwrap_or_else(|error| error.into_inner());
        used.retain(|_, (created, _)| *created + self.config.window > now);
        ensure!(
            used.len() < MAX_KNOCK_NONCES,
            "SPA nonce 缓存已满，请稍后重试"
        );
        used.insert(nonce.clone(), (now, source));
        Ok(KnockRequest {
            service: self.config.service.clone(),
            issued_at: unix_seconds,
            nonce,
            proof,
        })
    }
    pub fn verify(
        &self,
        request: &KnockRequest,
        now: Instant,
        unix_seconds: i64,
        source: IpAddr,
    ) -> Result<Instant> {
        ensure!(request.service == self.config.service, "SPA 服务不匹配");
        ensure!(
            unix_seconds.abs_diff(request.issued_at) <= self.config.window.as_secs(),
            "SPA 请求已过期"
        );
        let proof = URL_SAFE_NO_PAD
            .decode(&request.proof)
            .map_err(|_| anyhow::anyhow!("SPA 签名编码无效"))?;
        let mac = self.mac(&request.nonce, request.issued_at)?;
        mac.verify_slice(&proof)
            .map_err(|_| anyhow::anyhow!("SPA 签名无效"))?;
        let mut used = self.used.lock().unwrap_or_else(|error| error.into_inner());
        used.retain(|_, (created, _)| *created + self.config.window > now);
        ensure!(
            used.get(&request.nonce)
                .is_some_and(|(_, expected)| *expected == source),
            "SPA nonce 已使用、不存在或来源不匹配"
        );
        used.remove(&request.nonce);
        Ok(now + self.config.lease)
    }
    fn mac(&self, nonce: &str, issued_at: i64) -> Result<HmacSha256> {
        let mut mac = HmacSha256::new_from_slice(&self.config.secret)
            .map_err(|_| anyhow::anyhow!("SPA 密钥无效"))?;
        mac.update(self.config.service.as_bytes());
        mac.update(&[0]);
        mac.update(nonce.as_bytes());
        mac.update(&[0]);
        mac.update(&issued_at.to_be_bytes());
        Ok(mac)
    }

    fn sign(&self, nonce: &str, issued_at: i64) -> String {
        URL_SAFE_NO_PAD.encode(
            self.mac(nonce, issued_at)
                .expect("已由构造函数校验 SPA 密钥")
                .finalize()
                .into_bytes(),
        )
    }
}

const MAX_KNOCK_NONCES: usize = 65_536;

#[derive(Clone, Debug)]
pub struct BanLease {
    pub id: Uuid,
    pub source: SourceKey,
    pub until: Instant,
}

pub fn validate_port(port: u16) -> Result<()> {
    ensure!(port > 0, "端口无效");
    Ok(())
}

/// 独立 nftables 表的声明，调用方负责在受控系统进程中执行命令。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NftablesPolicy {
    pub table: String,
    pub chain: String,
    pub ports: Vec<u16>,
    pub lease_seconds: u64,
}

impl NftablesPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=64).contains(&self.table.len())
                && self
                    .table
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
            "nftables 表名无效"
        );
        ensure!(
            (1..=64).contains(&self.chain.len())
                && self
                    .chain
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
            "nftables 链名无效"
        );
        ensure!(
            !self.ports.is_empty() && self.ports.len() <= 128,
            "nftables 端口列表无效"
        );
        for port in &self.ports {
            validate_port(*port)?;
        }
        ensure!(
            (1..=86_400).contains(&self.lease_seconds),
            "nftables 租约时间无效"
        );
        Ok(())
    }

    /// 生成幂等规则脚本，脚本本身不执行外部命令。
    pub fn render(&self) -> Result<String> {
        self.validate()?;
        let ports = self
            .ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        Ok(format!(
            "add table inet {table}\nadd chain inet {table} {chain} {{ type filter hook input priority 0; policy drop; }}\nadd rule inet {table} {chain} tcp dport {{ {ports} }} ct state established,related accept\n",
            table = self.table,
            chain = self.chain,
            ports = ports
        ))
    }
}
