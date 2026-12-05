//! 在数据库中保存管理入口的手动地址封禁规则。

use super::now;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    sync::{Arc, RwLock, RwLockReadGuard},
};
use tunnel_session::State;
use tunnel_storage::{SourceLookup, SourceRule};
use uuid::Uuid;

const NAMESPACE: &str = "login_security";
const RULES: &str = "rules";
pub(super) const CAPACITY: usize = 1024;
const MAX_BYTES: usize = 262_144;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BanRule {
    pub id: Uuid,
    pub source: String,
    pub locked_at: u64,
    pub expires_at: Option<u64>,
}

impl BanRule {
    fn active(&self, time: u64) -> bool {
        self.expires_at.is_none_or(|until| until > time)
    }
}

pub enum BanRuleChange {
    Save {
        id: Option<Uuid>,
        source: SourceRule,
        duration: Option<u64>,
    },
    Remove(Uuid),
}

#[derive(Clone)]
struct Entry {
    rule: BanRule,
    source: SourceRule,
}

impl Entry {
    /// 登录判定与管理台测试共用有效期和来源匹配逻辑。
    fn matches(&self, lookup: &SourceLookup, time: u64) -> bool {
        self.rule.active(time) && lookup.matches(&self.source)
    }
}

#[derive(Clone)]
pub(super) struct Rules(Arc<Store>);

struct Store {
    state: Arc<State>,
    entries: RwLock<Vec<Entry>>,
    write: tokio::sync::Mutex<()>,
}

impl Rules {
    /// 读取有界规则快照，供同步登录检查使用。
    pub(super) async fn open(state: &Arc<State>) -> Result<Self> {
        let mut entries = Vec::new();
        if let Some(content) = state.db.runtime_value(NAMESPACE, RULES).await? {
            ensure!(content.len() <= MAX_BYTES, "封禁规则超过上限");
            let rules: Vec<BanRule> = serde_json::from_slice(&content).context("读取封禁规则")?;
            ensure!(rules.len() <= CAPACITY, "封禁规则数量超过上限");
            let time = now();
            for rule in rules {
                ensure!(
                    rule.expires_at.is_none_or(|until| until > rule.locked_at),
                    "封禁规则到期时间无效"
                );
                if rule.active(time) {
                    let source = SourceRule::parse(&rule.source)?;
                    entries.push(Entry { rule, source });
                }
            }
        }
        Ok(Self(Arc::new(Store {
            state: state.clone(),
            entries: RwLock::new(entries),
            write: tokio::sync::Mutex::new(()),
        })))
    }

    pub(super) fn locked_until(&self, ip: IpAddr) -> Option<u64> {
        let time = now();
        let lookup = SourceLookup::new(ip);
        self.read()
            .iter()
            .filter(|entry| entry.matches(&lookup, time))
            .map(|entry| entry.rule.expires_at.unwrap_or(u64::MAX))
            .max()
    }

    /// 读取当前快照中命中的规则，按规则列表顺序返回。
    pub(super) fn matching(&self, ip: IpAddr) -> Vec<BanRule> {
        let time = now();
        let lookup = SourceLookup::new(ip);
        self.read()
            .iter()
            .rev()
            .filter(|entry| entry.matches(&lookup, time))
            .map(|entry| entry.rule.clone())
            .collect()
    }

    pub(super) fn page(&self, keyword: &str, offset: usize, limit: usize) -> (Vec<BanRule>, usize) {
        let time = now();
        let entries = self.read();
        let mut items = Vec::with_capacity(limit);
        let mut total = 0;
        for entry in entries.iter().rev().filter(|entry| entry.rule.active(time)) {
            if !keyword.is_empty() && !entry.rule.source.to_ascii_lowercase().contains(keyword) {
                continue;
            }
            if total >= offset && items.len() < limit {
                items.push(entry.rule.clone());
            }
            total += 1;
        }
        (items, total)
    }

    pub(super) async fn change(&self, change: BanRuleChange) -> Result<Option<BanRule>> {
        let store = self.clone();
        // 请求结束后继续完成已开始的持久化和规则快照发布。
        tokio::spawn(async move {
            let _permit = store.0.write.lock().await;
            store.apply(change).await
        })
        .await
        .context("提交封禁规则")?
    }

    async fn apply(&self, change: BanRuleChange) -> Result<Option<BanRule>> {
        let time = now();
        let mut entries = self.read().clone();
        let result = match change {
            BanRuleChange::Save {
                id,
                source,
                duration,
            } => {
                let canonical = source.to_string();
                if id.is_some()
                    && !entries
                        .iter()
                        .any(|entry| Some(entry.rule.id) == id && entry.rule.active(time))
                {
                    return Ok(None);
                }
                let previous = entries
                    .iter()
                    .find(|entry| entry.rule.active(time) && Some(entry.rule.id) == id);
                let rule = BanRule {
                    id: previous.map_or_else(Uuid::new_v4, |entry| entry.rule.id),
                    source: canonical,
                    locked_at: previous.map_or(time, |entry| entry.rule.locked_at),
                    expires_at: duration
                        .map(|seconds| time.checked_add(seconds).context("封禁时间超出范围"))
                        .transpose()?,
                };
                entries.retain(|entry| entry.rule.active(time) && entry.rule.id != rule.id);
                if entries.iter().any(|entry| entry.rule.source == rule.source) {
                    return Err(RuleConflict::Duplicate.into());
                }
                if entries.len() >= CAPACITY {
                    return Err(RuleConflict::Capacity.into());
                }
                entries.push(Entry {
                    rule: rule.clone(),
                    source,
                });
                Some(rule)
            }
            BanRuleChange::Remove(id) => {
                let previous = entries
                    .iter()
                    .find(|entry| entry.rule.id == id)
                    .map(|entry| entry.rule.clone());
                entries.retain(|entry| entry.rule.active(time) && entry.rule.id != id);
                previous
            }
        };
        self.write(&entries).await?;
        *self
            .0
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = entries;
        Ok(result)
    }

    fn read(&self) -> RwLockReadGuard<'_, Vec<Entry>> {
        self.0
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn write(&self, entries: &[Entry]) -> Result<()> {
        if entries.is_empty() {
            return self.0.state.db.remove_runtime_value(NAMESPACE, RULES).await;
        }
        let records: Vec<_> = entries.iter().map(|entry| &entry.rule).collect();
        let content = serde_json::to_vec(&records)?;
        ensure!(content.len() <= MAX_BYTES, "封禁规则超过上限");
        self.0
            .state
            .db
            .set_runtime_value(NAMESPACE, RULES, &content)
            .await
    }
}

#[derive(Debug)]
pub enum RuleConflict {
    Duplicate,
    Capacity,
}

impl std::fmt::Display for RuleConflict {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Duplicate => fmt.write_str("来源已存在"),
            Self::Capacity => fmt.write_str("封禁规则数量已满"),
        }
    }
}

impl std::error::Error for RuleConflict {}
