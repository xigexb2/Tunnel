//! 管理入口的有界 IP 封禁，可在同一节点重启后恢复。

mod automatic;
mod rules;

pub(super) use rules::{BanRule, BanRuleChange, RuleConflict};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};
use tunnel_session::State;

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

    fn insert(&mut self, ban: LoginIpBan, order: u64) {
        self.remove(ban.ip);
        self.by_ip.insert(ban.ip, Entry { order, ban });
        self.by_order.insert(order, ban);
        self.by_expiry.insert((ban.expires_at, ban.ip));
        self.next_order = self.next_order.max(order + 1);
    }

    fn active(&self, now: u64) -> impl DoubleEndedIterator<Item = LoginIpBan> + '_ {
        self.by_order
            .values()
            .copied()
            .filter(move |ban| ban.expires_at > now)
    }
}

/// 进程内共享封禁索引，以数据库事务持久化当前记录。
#[derive(Clone)]
pub struct LoginIpBans(Arc<Store>);

struct Store {
    entries: RwLock<Entries>,
    state: Arc<State>,
    // 串行提交临时封禁，并记录失败后是否要对照数据库清理旧条目。
    writes: tokio::sync::Mutex<bool>,
    rules: rules::Rules,
}

impl LoginIpBans {
    /// 从数据库加载封禁索引，启动时清理失效或超限的记录。
    pub async fn open(state: &Arc<State>, capacity: usize) -> Result<Self> {
        validate_capacity(capacity)?;
        let entries = automatic::load(&state.db, capacity).await?;
        let rules = rules::Rules::open(state).await?;
        Ok(Self(Arc::new(Store {
            entries: RwLock::new(entries),
            state: state.clone(),
            writes: tokio::sync::Mutex::new(false),
            rules,
        })))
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

    /// 查询规则命中情况，独立于单个地址的封禁记录。
    pub(super) fn matching_rules(&self, ip: IpAddr) -> Vec<BanRule> {
        self.0.rules.matching(ip)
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
