//! 按地址持久化临时封禁，管理写入和策略变更共用事务边界。

use super::{Entries, Ipv6Addr, LoginIpBan, LoginIpBans, make_ban, now, validate_capacity};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr};
use tunnel_storage::Database;

const NAMESPACE: &str = "login_ip_bans";
const MAX_RECORD_BYTES: usize = 128;
type Setting<'a> = (&'a str, &'a str, &'a [u8]);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    order: u64,
    locked_at: u64,
    expires_at: u64,
}

/// 按保存的次序恢复内存索引，并移除过期或超过容量的数据库记录。
pub(super) async fn load(database: &Database, capacity: usize) -> Result<Entries> {
    let mut entries = Entries::new(capacity);
    let time = now();
    let mut removed = Vec::new();
    for (key, value) in database.runtime_entries(NAMESPACE).await? {
        let ip: IpAddr = key.parse().context("封禁记录的地址无效")?;
        ensure!(value.len() <= MAX_RECORD_BYTES, "IP 封禁记录超过大小上限");
        let record: Record = serde_json::from_slice(&value).context("解析 IP 封禁记录")?;
        ensure!(
            ip.to_canonical().to_string() == key
                && record.expires_at > record.locked_at
                && record.order < u64::MAX,
            "IP 封禁记录无效"
        );
        if record.expires_at <= time {
            removed.push(key);
        } else {
            ensure!(
                !entries.by_order.contains_key(&record.order),
                "IP 封禁记录次序重复"
            );
            let ban = LoginIpBan {
                ip,
                locked_at: record.locked_at,
                expires_at: record.expires_at,
            };
            entries.insert(ban, record.order);
        }
    }
    removed.extend(
        capacity_removals(&entries, time, capacity)
            .into_iter()
            .map(|ip| ip.to_string()),
    );
    if !removed.is_empty() {
        database
            .update_runtime_entries(NAMESPACE, &removed, None)
            .await?;
        entries.trim();
    }
    Ok(entries)
}

/// 收集过期记录，并按插入次序将仍有效的记录缩减至指定容量。
fn capacity_removals(entries: &Entries, time: u64, capacity: usize) -> BTreeSet<IpAddr> {
    let mut removed: BTreeSet<_> = entries
        .by_expiry
        .range(..=(time, IpAddr::V6(Ipv6Addr::from(u128::MAX))))
        .map(|(_, ip)| *ip)
        .collect();
    let excess = (entries.by_ip.len() - removed.len()).saturating_sub(capacity);
    removed.extend(entries.active(time).take(excess).map(|ban| ban.ip));
    removed
}

impl LoginIpBans {
    /// 自动触发封禁，已在有效期的地址保持原有到期时间。
    pub async fn lock_with_duration(&self, ip: IpAddr, duration: u64) -> Result<u64> {
        self.insert_owned(ip, duration, true).await
    }

    /// 添加或更新单一地址的封禁，保留仍有效记录的原始封禁时间。
    pub async fn put(&self, ip: IpAddr, duration: u64) -> Result<u64> {
        self.insert_owned(ip, duration, false).await
    }

    async fn insert_owned(&self, ip: IpAddr, duration: u64, automatic: bool) -> Result<u64> {
        let store = self.clone();
        // 请求取消后仍完成已经开始的数据库提交和内存更新。
        tokio::spawn(async move {
            store
                .apply_insert(ip.to_canonical(), duration, automatic)
                .await
        })
        .await
        .context("提交管理入口 IP 封禁操作")?
    }

    async fn apply_insert(&self, ip: IpAddr, duration: u64, automatic: bool) -> Result<u64> {
        let mut dirty = self.0.writes.lock().await;
        if automatic && let Some(until) = self.locked_until(ip) {
            return Ok(until);
        }
        let time = now();
        let mut ban = make_ban(ip, time, duration)?;
        let (order, removed) = {
            let entries = self.read();
            let previous = entries
                .by_ip
                .get(&ip)
                .filter(|entry| entry.ban.expires_at > time);
            if let Some(entry) = previous {
                ban.locked_at = entry.ban.locked_at;
            }
            let capacity = entries.capacity - usize::from(previous.is_none());
            let order = previous.map_or(entries.next_order, |entry| entry.order);
            ensure!(order < u64::MAX, "IP 封禁记录次序溢出");
            (order, capacity_removals(&entries, time, capacity))
        };
        let record = serde_json::to_vec(&Record {
            order,
            locked_at: ban.locked_at,
            expires_at: ban.expires_at,
        })?;
        let result = self
            .save_changes(&mut dirty, &removed, Some((&ip.to_string(), &record)), None)
            .await;
        if result.is_ok() || automatic {
            // 数据库暂不可用时，自动封禁仍对当前进程立即生效。
            let mut entries = self.write();
            for expired in removed {
                entries.remove(expired);
            }
            entries.insert(ban, order);
            *dirty = result.is_err();
        }
        result.map(|()| ban.expires_at)
    }

    /// 移除指定的有效地址，同时清理已过期的记录。
    pub async fn remove(&self, ip: IpAddr) -> Result<bool> {
        let store = self.clone();
        tokio::spawn(async move { store.apply_remove(Some(ip.to_canonical())).await })
            .await
            .context("解除管理入口 IP 封禁")?
    }

    /// 解除全部临时封禁，手动地址规则使用独立的配置。
    pub async fn clear(&self) -> Result<()> {
        let store = self.clone();
        tokio::spawn(async move { store.apply_remove(None).await })
            .await
            .context("清空管理入口 IP 封禁")??;
        Ok(())
    }

    async fn apply_remove(&self, ip: Option<IpAddr>) -> Result<bool> {
        let mut dirty = self.0.writes.lock().await;
        let time = now();
        let (removed, was_active) = {
            let entries = self.read();
            if let Some(ip) = ip {
                let was_active = entries
                    .by_ip
                    .get(&ip)
                    .is_some_and(|entry| entry.ban.expires_at > time);
                let mut removed = capacity_removals(&entries, time, entries.capacity);
                if entries.by_ip.contains_key(&ip) {
                    removed.insert(ip);
                }
                (removed, was_active)
            } else {
                (entries.by_ip.keys().copied().collect(), false)
            }
        };
        self.save_changes(&mut dirty, &removed, None, None).await?;
        let mut entries = self.write();
        for address in removed {
            entries.remove(address);
        }
        if ip.is_none() {
            entries.next_order = 0;
        }
        Ok(was_active)
    }

    /// 由安全策略任务调用，将新容量和被淘汰的封禁记录一起提交。
    pub(crate) async fn set_capacity(&self, capacity: usize, setting: Setting<'_>) -> Result<()> {
        validate_capacity(capacity)?;
        let mut dirty = self.0.writes.lock().await;
        let removed = capacity_removals(&self.read(), now(), capacity);
        self.save_changes(&mut dirty, &removed, None, Some(setting))
            .await?;
        let mut entries = self.write();
        for address in removed {
            entries.remove(address);
        }
        entries.capacity = capacity;
        Ok(())
    }

    async fn save_changes(
        &self,
        dirty: &mut bool,
        removed: &BTreeSet<IpAddr>,
        entry: Option<(&str, &[u8])>,
        setting: Option<Setting<'_>>,
    ) -> Result<()> {
        let database = &self.0.state.db;
        let keys = if *dirty {
            // 先前写入失败时，清理仍在数据库中的内存淘汰项。
            // 仅提交数据库存在的键，内存临时封禁不会扩大删除批次。
            let durable = database.runtime_entries(NAMESPACE).await?;
            let entries = self.read();
            let mut keys = Vec::new();
            for (key, _) in durable {
                let address = key.parse::<IpAddr>().context("封禁记录的地址无效")?;
                if removed.contains(&address) || !entries.by_ip.contains_key(&address) {
                    keys.push(key);
                }
            }
            keys
        } else {
            removed.iter().map(ToString::to_string).collect()
        };
        if let Some(setting) = setting {
            database
                .update_runtime_entries_with_value(NAMESPACE, &keys, entry, setting)
                .await?;
        } else if !keys.is_empty() || entry.is_some() {
            database
                .update_runtime_entries(NAMESPACE, &keys, entry)
                .await?;
        }
        *dirty = false;
        Ok(())
    }
}
