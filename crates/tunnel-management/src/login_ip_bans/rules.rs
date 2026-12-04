//! 手动封禁规则使用独立的有界快照，保留自动封禁日志的重放方式。

use super::now;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock, RwLockReadGuard},
};
use tunnel_storage::{SourceLookup, SourceRule};
use uuid::Uuid;

const FILE: &str = "login-ban-rules.v1.json";
const STAGING: &str = "login-ban-rules.v1.tmp";
pub(super) const CAPACITY: usize = 1024;
const MAX_BYTES: u64 = 262_144;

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

#[derive(Clone)]
pub(super) struct Rules(Arc<Store>);

struct Store {
    dir: PathBuf,
    entries: RwLock<Vec<Entry>>,
    write: Arc<tokio::sync::Mutex<()>>,
}

impl Rules {
    pub(super) fn open(dir: &Path) -> Result<Self> {
        let mut entries = Vec::new();
        match File::open(dir.join(FILE)) {
            Ok(file) => {
                let mut content = Vec::new();
                file.take(MAX_BYTES + 1).read_to_end(&mut content)?;
                ensure!(content.len() as u64 <= MAX_BYTES, "封禁规则文件超过上限");
                let rules: Vec<BanRule> =
                    serde_json::from_slice(&content).context("读取封禁规则")?;
                ensure!(rules.len() <= CAPACITY, "封禁规则数量超过上限");
                for rule in rules {
                    ensure!(
                        rule.expires_at.is_none_or(|until| until > rule.locked_at),
                        "封禁规则到期时间无效"
                    );
                    if rule.active(now()) {
                        let source = SourceRule::parse(&rule.source)?;
                        entries.push(Entry { rule, source });
                    }
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("打开封禁规则"),
        }
        Ok(Self(Arc::new(Store {
            dir: dir.to_owned(),
            entries: RwLock::new(entries),
            write: Arc::new(tokio::sync::Mutex::new(())),
        })))
    }

    pub(super) fn locked_until(&self, ip: IpAddr) -> Option<u64> {
        let time = now();
        let lookup = SourceLookup::new(ip);
        self.read()
            .iter()
            .filter(|entry| entry.rule.active(time) && lookup.matches(&entry.source))
            .map(|entry| entry.rule.expires_at.unwrap_or(u64::MAX))
            .max()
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
        let permit = store.0.write.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.apply(change)
        })
        .await
        .context("提交封禁规则")?
    }

    fn apply(&self, change: BanRuleChange) -> Result<Option<BanRule>> {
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
        self.write(&entries)?;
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

    fn write(&self, entries: &[Entry]) -> Result<()> {
        let records: Vec<_> = entries.iter().map(|entry| &entry.rule).collect();
        let content = serde_json::to_vec(&records)?;
        ensure!(content.len() as u64 <= MAX_BYTES, "封禁规则文件超过上限");
        let staging = self.0.dir.join(STAGING);
        match fs::remove_file(&staging) {
            Ok(()) => (),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("清理封禁规则暂存文件"),
        }
        tunnel_pki::write_new(&staging, &content).context("保存封禁规则暂存文件")?;
        fs::rename(staging, self.0.dir.join(FILE)).context("替换封禁规则文件")?;
        #[cfg(unix)]
        if let Err(error) = File::open(&self.0.dir).and_then(|dir| dir.sync_all()) {
            tracing::warn!(%error, "封禁规则目录同步失败");
        }
        Ok(())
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
