//! DDNS 任务、观测结果和服务端更新决策。

use crate::{AddressFamily, DdnsRecordType, DdnsRecordValue, ObservedAddress, validate_probe_url};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::IpAddr};
use uuid::Uuid;

const MAX_CREDENTIAL_ID_CHARS: usize = 96;
const MAX_CREDENTIAL_ID_BYTES: usize = 384;

/// 判断会改变日志、路径、终端或双向文本边界的 Unicode 格式字符。
fn is_unsafe_unicode_character(character: char) -> bool {
    let code = character as u32;
    character.is_control()
        || character.is_whitespace()
        || matches!(
            code,
            0x00AD
                | 0x061C
                | 0x06DD
                | 0x070F
                | 0x08E2
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
                | 0xE0001
                | 0xE0020..=0xE007F
                | 0xE000..=0xF8FF
                | 0xF0000..=0xFFFFD
                | 0x100000..=0x10FFFD
        )
}

/// 校验凭据编号，允许中文及其他 Unicode 字符，同时拒绝控制符、空白和
/// 会改变路径、日志或命令边界的分隔符。长度同时受字符数和 UTF-8 字节数限制。
pub fn valid_credential_id(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_CREDENTIAL_ID_CHARS
        && value.len() <= MAX_CREDENTIAL_ID_BYTES
        && value.chars().all(|character| {
            !is_unsafe_unicode_character(character)
                && !matches!(
                    character,
                    '/' | '\\' | '\0' | '\'' | '"' | '`' | ';' | '$' | '|' | '&' | '<' | '>'
                )
        })
}

/// DDNS 的执行归属。
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DdnsMode {
    #[default]
    ServerManaged,
    ClientManaged,
    Hybrid,
}

/// DDNS 任务的当前状态。
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DdnsState {
    #[default]
    Pending,
    Observing,
    Unchanged,
    WaitingConfirmation,
    Updating,
    Healthy,
    Conflict,
    Backoff,
    Disabled,
}

/// 服务端分配给客户端的探测任务标识。
pub type ProbeId = String;

/// 服务端保存的 DDNS 任务定义。
#[derive(Clone, Debug, Serialize)]
pub struct DdnsTask {
    pub id: Uuid,
    pub owner: String,
    pub client_id: Uuid,
    pub name: String,
    /// 管理台展示的任务备注。
    #[serde(default)]
    pub remark: String,
    pub mode: DdnsMode,
    pub provider: String,
    /// 服务端凭据编号，明文凭据只存在独立加密表中。
    #[serde(default)]
    pub credential_id: Option<String>,
    pub zone: String,
    pub record_name: String,
    /// DNS 记录类型。缺省时按旧任务的地址族恢复 A 或 AAAA。
    pub record_kind: DdnsRecordType,
    /// 地址探测使用的地址族，文本记录任务仅保留该字段用于旧协议兼容。
    pub record_type: AddressFamily,
    pub enabled: bool,
    pub interval_secs: u32,
    pub min_change_interval_secs: u32,
    pub confirm_samples: u16,
    pub revision: i64,
    /// 服务端下发给客户端的 HTTPS 探测地址，首项通常是 Tunnel 自身回显端点。
    #[serde(default)]
    pub probe_urls: Vec<String>,
    /// 兼容旧配置字段。当前 DDNS 统一由服务端更新，该字段必须为 false。
    #[serde(default, skip_serializing)]
    pub client_fallback: bool,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
}

/// 兼容 v0.0.8 仅保存地址族的任务配置。缺少新字段时按旧地址族恢复记录类型。
#[derive(Deserialize)]
struct DdnsTaskWire {
    id: Uuid,
    owner: String,
    client_id: Uuid,
    name: String,
    #[serde(default)]
    remark: String,
    provider: String,
    #[serde(default)]
    credential_id: Option<String>,
    zone: String,
    record_name: String,
    #[serde(default)]
    record_kind: Option<DdnsRecordType>,
    record_type: AddressFamily,
    enabled: bool,
    interval_secs: u32,
    min_change_interval_secs: u32,
    confirm_samples: u16,
    revision: i64,
    #[serde(default)]
    probe_urls: Vec<String>,
    #[serde(default = "default_ttl")]
    ttl: u32,
}

impl<'de> Deserialize<'de> for DdnsTask {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let task = DdnsTaskWire::deserialize(deserializer)?;
        let record_kind = task
            .record_kind
            .unwrap_or_else(|| DdnsRecordType::from(task.record_type));
        Ok(Self {
            id: task.id,
            owner: task.owner,
            client_id: task.client_id,
            name: task.name,
            remark: task.remark,
            // 兼容旧数据库中的客户端或混合配置，读取后统一归一为服务端托管。
            mode: DdnsMode::ServerManaged,
            provider: task.provider,
            credential_id: task.credential_id,
            zone: task.zone,
            record_name: task.record_name,
            record_kind,
            record_type: task.record_type,
            enabled: task.enabled,
            interval_secs: task.interval_secs,
            min_change_interval_secs: task.min_change_interval_secs,
            confirm_samples: task.confirm_samples,
            revision: task.revision,
            probe_urls: task.probe_urls,
            client_fallback: false,
            ttl: task.ttl,
        })
    }
}

fn default_ttl() -> u32 {
    120
}

impl DdnsTask {
    /// 校验任务边界，避免把无效任务交给调度器。
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.owner.is_empty() && self.owner.len() <= 64,
            "DDNS 归属无效"
        );
        ensure!(
            !self.name.trim().is_empty() && self.name.chars().count() <= 120,
            "DDNS 名称无效"
        );
        ensure!(self.remark.chars().count() <= 500, "DDNS 备注过长");
        ensure!(
            !self.provider.is_empty() && self.provider.len() <= 64,
            "DNS 服务商无效"
        );
        if let Some(credential_id) = &self.credential_id {
            ensure!(valid_credential_id(credential_id), "DNS 服务商凭据编号无效");
        }
        ensure!(
            !self.zone.is_empty() && self.zone.len() <= 253,
            "DNS 区域无效"
        );
        ensure!(
            !self.record_name.is_empty() && self.record_name.len() <= 253,
            "DNS 记录名无效"
        );
        ensure!(
            (30..=86_400).contains(&self.interval_secs),
            "DDNS 周期超出范围"
        );
        ensure!(
            self.min_change_interval_secs <= 604_800,
            "DDNS 最小变更间隔超出范围"
        );
        ensure!(
            (1..=10).contains(&self.confirm_samples),
            "DDNS 确认次数超出范围"
        );
        ensure!(self.revision >= 0, "DDNS 版本无效");
        if self.record_kind.is_address_record() {
            ensure!(
                !self.probe_urls.is_empty() && self.probe_urls.len() <= 9,
                "DDNS 探测地址无效"
            );
            for url in &self.probe_urls {
                validate_probe_url(url)?;
            }
        } else {
            ensure!(
                self.mode == DdnsMode::ServerManaged,
                "DDNS 仅支持服务端托管"
            );
            ensure!(!self.client_fallback, "DDNS 仅支持服务端更新");
            ensure!(self.probe_urls.is_empty(), "文本记录不需要公网探测地址");
        }
        ensure!((30..=86_400).contains(&self.ttl), "DDNS TTL 无效");
        if self.record_kind == DdnsRecordType::A {
            ensure!(
                self.record_type == AddressFamily::Ipv4,
                "A 记录必须使用 IPv4"
            );
        }
        if self.record_kind == DdnsRecordType::Aaaa {
            ensure!(
                self.record_type == AddressFamily::Ipv6,
                "AAAA 记录必须使用 IPv6"
            );
        }
        ensure!(
            self.mode == DdnsMode::ServerManaged,
            "DDNS 仅支持服务端托管"
        );
        ensure!(!self.client_fallback, "DDNS 仅支持服务端更新");
        Ok(())
    }
}

/// 客户端一次公网地址探测结果。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProbeObservation {
    pub task_id: Uuid,
    pub client_id: Uuid,
    pub probe_id: ProbeId,
    pub observed: ObservedAddress,
    pub observed_at: i64,
    pub sequence: u64,
    pub config_revision: i64,
}

impl ProbeObservation {
    /// 校验观测结果与任务身份和时间窗口。
    pub fn validate(&self, task: &DdnsTask, now: i64) -> Result<()> {
        ensure!(self.task_id == task.id, "DDNS 任务不匹配");
        ensure!(self.client_id == task.client_id, "DDNS 客户端不匹配");
        ensure!(self.config_revision == task.revision, "DDNS 配置版本不匹配");
        ensure!(self.sequence > 0, "DDNS 序列号无效");
        ensure!(
            now.abs_diff(self.observed_at) <= 300,
            "DDNS 观测时间超出窗口"
        );
        ensure!(
            task.record_kind.is_address_record(),
            "文本记录不接受客户端地址探测"
        );
        ensure!(
            self.observed.family == task.record_type,
            "DDNS 地址族不匹配"
        );
        Ok(())
    }
}

/// 任务运行态，调用方负责持久化。
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DdnsTaskState {
    pub state: DdnsState,
    pub last_sequence: u64,
    pub last_observed: Option<ObservedAddress>,
    pub last_confirmed: Option<ObservedAddress>,
    pub pending_samples: Vec<ObservedAddress>,
    pub last_success_at: Option<i64>,
    pub next_attempt_at: Option<i64>,
    pub failure_code: Option<String>,
    pub server_record: Option<IpAddr>,
    pub last_written: Option<IpAddr>,
    pub last_provider_record_id: Option<String>,
    /// 手动维护的文本记录值，地址记录仍使用旧字段保持协议兼容。
    #[serde(default)]
    pub manual_value: Option<DdnsRecordValue>,
}

/// 服务端收到观测后的动作。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateDecision {
    IgnoreDuplicate,
    IgnoreUnchanged,
    WaitForConfirmation {
        samples: usize,
    },
    Update {
        address: ObservedAddress,
    },
    Conflict {
        current: Option<IpAddr>,
        observed: ObservedAddress,
    },
}

/// 根据观测结果决定是否发起 DNS 更新。
pub fn decide_update(
    task: &DdnsTask,
    state: &DdnsTaskState,
    observation: &ProbeObservation,
    now: i64,
) -> Result<UpdateDecision> {
    task.validate()?;
    observation.validate(task, now)?;
    if observation.sequence <= state.last_sequence {
        return Ok(UpdateDecision::IgnoreDuplicate);
    }
    if state.last_confirmed.as_ref() == Some(&observation.observed) {
        return Ok(UpdateDecision::IgnoreUnchanged);
    }
    if let Some(last_success) = state.last_success_at {
        let elapsed = now.saturating_sub(last_success);
        if elapsed < i64::from(task.min_change_interval_secs) {
            return Ok(UpdateDecision::WaitForConfirmation {
                samples: state.pending_samples.len(),
            });
        }
    }
    let samples = state
        .pending_samples
        .iter()
        .filter(|item| *item == &observation.observed)
        .count()
        .saturating_add(1);
    if samples < usize::from(task.confirm_samples) {
        return Ok(UpdateDecision::WaitForConfirmation { samples });
    }
    if let Some(current) = state.server_record
        && state.last_written.is_some_and(|last| last != current)
        && Some(current) != state.last_confirmed.as_ref().map(|value| value.address)
    {
        return Ok(UpdateDecision::Conflict {
            current: Some(current),
            observed: observation.observed.clone(),
        });
    }
    Ok(UpdateDecision::Update {
        address: observation.observed.clone(),
    })
}

/// 将待确认样本按地址聚合，限制状态大小。
pub fn compact_samples(samples: &[ObservedAddress], maximum: usize) -> HashMap<IpAddr, usize> {
    let mut counts = HashMap::new();
    for item in samples.iter().rev().take(maximum) {
        *counts.entry(item.address).or_insert(0) += 1;
    }
    counts
}
