//! 管理入口的有界 IP 封禁，可在同一节点重启后恢复。

mod journal;
mod rules;

pub(super) use rules::{BanRule, BanRuleChange, RuleConflict};

use anyhow::{Context, Result, ensure};
use journal::Journal;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv6Addr},
    path::Path,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

pub const DEFAULT_LOGIN_BAN_CAPACITY: usize = 10_000;
pub const MAX_LOGIN_BAN_CAPACITY: usize = 100_000;

#[derive(Clone, Copy, Serialize)]
pub struct LoginIpBan {
    pub ip: IpAddr,
    pub locked_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Copy)]
struct Entry {
    order: u64,
    ban: LoginIpBan,
}

#[derive(Clone)]
struct Entries {
    by_ip: HashMap<IpAddr, Entry>,
    by_order: BTreeMap<u64, LoginIpBan>,
    by_expiry: BTreeSet<(u64, IpAddr)>,
    next_order: u64,
    capacity: usize,
}

impl Entries {
    fn new(capacity: usize) -> Self {
        Self {
            by_ip: HashMap::new(),
            by_order: BTreeMap::new(),
            by_expiry: BTreeSet::new(),
            next_order: 0,
            capacity,
        }
    }

    fn purge(&mut self, now: u64) {
        while let Some((until, ip)) = self.by_expiry.first().copied() {
            if until > now {
                break;
            }
            self.remove(ip);
        }
    }

    fn remove(&mut self, ip: IpAddr) -> Option<Entry> {
        let entry = self.by_ip.remove(&ip)?;
        self.by_order.remove(&entry.order);
        self.by_expiry.remove(&(entry.ban.expires_at, ip));
        Some(entry)
    }

    fn trim(&mut self) {
        while self.by_ip.len() > self.capacity {
            let Some((_, oldest)) = self.by_order.first_key_value() else {
                break;
            };
            self.remove(oldest.ip);
        }
    }

    fn insert(&mut self, ban: LoginIpBan) {
        let order = self.remove(ban.ip).map_or_else(
            || {
                let order = self.next_order;
                self.next_order += 1;
                order
            },
            |entry| entry.order,
        );
        self.by_ip.insert(ban.ip, Entry { order, ban });
        self.by_order.insert(order, ban);
        self.by_expiry.insert((ban.expires_at, ban.ip));
        self.trim();
    }

    fn active(&self, now: u64) -> impl DoubleEndedIterator<Item = LoginIpBan> + '_ {
        self.by_order
            .values()
            .copied()
            .filter(move |ban| ban.expires_at > now)
    }
}

/// 进程内共享状态。查询使用短临界区，文件写入由阻塞工作线程串行执行。
#[derive(Clone)]
pub struct LoginIpBans(Arc<Store>);

struct Store {
    entries: RwLock<Entries>,
    journal: Arc<tokio::sync::Mutex<Journal>>,
    rules: rules::Rules,
}

impl LoginIpBans {
    pub async fn open(data: &Path, capacity: usize) -> Result<Self> {
        validate_capacity(capacity)?;
        let data = data.to_owned();
        tokio::task::spawn_blocking(move || {
            let (mut journal, mut entries) = Journal::open(&data, capacity)?;
            entries.purge(now());
            if journal.needs_compaction(capacity) {
                journal.replace(entries.by_order.values().copied())?;
            }
            let rules = rules::Rules::open(&data)?;
            Ok(Self(Arc::new(Store {
                entries: RwLock::new(entries),
                journal: Arc::new(tokio::sync::Mutex::new(journal)),
                rules,
            })))
        })
        .await
        .context("读取管理入口 IP 封禁记录")?
    }

    pub fn locked_until(&self, ip: IpAddr) -> Option<u64> {
        self.read()
            .by_ip
            .get(&ip.to_canonical())
            .map(|entry| entry.ban.expires_at)
            .filter(|until| *until > now())
            .or_else(|| self.0.rules.locked_until(ip))
    }

    pub(super) fn rules(
        &self,
        keyword: &str,
        offset: usize,
        limit: usize,
    ) -> (Vec<BanRule>, usize) {
        self.0.rules.page(keyword, offset, limit)
    }

    pub(super) async fn change_rule(&self, change: BanRuleChange) -> Result<Option<BanRule>> {
        self.0.rules.change(change).await
    }

    pub fn list(&self) -> Vec<LoginIpBan> {
        self.read().active(now()).rev().collect()
    }

    pub fn page(
        &self,
        ip: Option<IpAddr>,
        keyword: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> (Vec<LoginIpBan>, usize) {
        let entries = self.read();
        let now = now();
        if let Some(ip) = ip {
            let entry = entries.by_ip.get(&ip.to_canonical()).filter(|entry| {
                entry.ban.expires_at > now
                    && keyword.is_none_or(|value| ip.to_canonical().to_string().contains(value))
            });
            let rows = entry
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|entry| entry.ban)
                .collect();
            return (rows, usize::from(entry.is_some()));
        }
        if let Some(keyword) = keyword {
            let mut rows = Vec::with_capacity(limit);
            let mut total = 0;
            for ban in entries
                .active(now)
                .rev()
                .filter(|ban| ban.ip.to_string().contains(keyword))
            {
                if total >= offset && rows.len() < limit {
                    rows.push(ban);
                }
                total += 1;
            }
            return (rows, total);
        }
        let expired = entries
            .by_expiry
            .range(..=(now, IpAddr::V6(Ipv6Addr::from(u128::MAX))))
            .count();
        let total = entries.by_ip.len() - expired;
        let rows = entries.active(now).rev().skip(offset).take(limit).collect();
        (rows, total)
    }

    pub async fn lock_with_duration(&self, ip: IpAddr, duration: u64) -> Result<u64> {
        let ip = ip.to_canonical();
        self.persist(move |store, journal| {
            if let Some(until) = store.locked_until(ip) {
                return Ok(until);
            }
            let now = now();
            let ban = make_ban(ip, now, duration)?;
            let persisted = store.append(journal, ban);
            let mut entries = store.write();
            // 磁盘写入失败时，当前进程仍立即拦截此 IP。
            entries.purge(now);
            entries.insert(ban);
            persisted.map(|()| ban.expires_at)
        })
        .await
    }

    pub async fn put(&self, ip: IpAddr, duration: u64) -> Result<u64> {
        self.replace(move |entries, now| {
            let ip = ip.to_canonical();
            let mut ban = make_ban(ip, now, duration)?;
            if let Some(previous) = entries.by_ip.get(&ip) {
                ban.locked_at = previous.ban.locked_at;
            }
            entries.insert(ban);
            Ok(ban.expires_at)
        })
        .await
    }

    pub async fn remove(&self, ip: IpAddr) -> Result<bool> {
        self.replace(move |entries, _| Ok(entries.remove(ip.to_canonical()).is_some()))
            .await
    }

    pub async fn clear(&self) -> Result<()> {
        self.replace(|entries, _| {
            *entries = Entries::new(entries.capacity);
            Ok(())
        })
        .await
    }

    pub async fn set_capacity(&self, capacity: usize) -> Result<()> {
        validate_capacity(capacity)?;
        self.replace(move |entries, _| {
            entries.capacity = capacity;
            entries.trim();
            Ok(())
        })
        .await
    }

    async fn replace<T: Send + 'static>(
        &self,
        change: impl FnOnce(&mut Entries, u64) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.persist(move |store, journal| {
            let mut candidate = store.read().clone();
            let now = now();
            candidate.purge(now);
            let result = change(&mut candidate, now)?;
            journal.replace(candidate.by_order.values().copied())?;
            *store.write() = candidate;
            Ok(result)
        })
        .await
    }

    async fn persist<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Self, &mut Journal) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.clone();
        let mut journal = self.0.journal.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            // 请求取消后仍完成已进入持久化的操作，再释放写入许可。
            operation(&store, &mut journal)
        })
        .await
        .context("提交管理入口 IP 封禁操作")?
    }

    fn append(&self, journal: &mut Journal, ban: LoginIpBan) -> Result<()> {
        let entries = self.read();
        if journal.needs_compaction(entries.capacity) {
            let active = entries.active(ban.locked_at).collect::<Vec<_>>();
            drop(entries);
            journal.replace(active.into_iter())?;
        }
        journal.append(ban)
    }

    fn read(&self) -> RwLockReadGuard<'_, Entries> {
        self.0
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Entries> {
        self.0
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn make_ban(ip: IpAddr, now: u64, duration: u64) -> Result<LoginIpBan> {
    ensure!(duration > 0, "IP 封禁时长须大于零");
    let expires_at = now
        .checked_add(duration)
        .context("IP 封禁时长超过可用范围")?;
    Ok(LoginIpBan {
        ip,
        locked_at: now,
        expires_at,
    })
}

fn validate_capacity(capacity: usize) -> Result<()> {
    ensure!(
        (1..=MAX_LOGIN_BAN_CAPACITY).contains(&capacity),
        "IP 封禁容量须为 1～{MAX_LOGIN_BAN_CAPACITY}"
    );
    Ok(())
}

fn now() -> u64 {
    tunnel_pki::now().max(0) as u64
}
