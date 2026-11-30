//! 为每个映射共享已在数据库中预留的双向字节额度

use crate::State;
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering::Relaxed},
    },
};
use tokio::sync::Mutex;
use tunnel_storage::{Database, QuotaDirection, RouteQuotaRow};

const ALLOCATION: i64 = 64 * 1024;

pub(super) type RouteQuotas = HashMap<String, HashMap<String, Arc<RouteQuota>>>;

pub struct RouteQuota {
    owner: String,
    path: String,
    revision: i64,
    relay_after: i64,
    ingress: Allowance,
    egress: Allowance,
}

struct Allowance {
    remaining: AtomicI64,
    reserved: AtomicI64,
    refill: Mutex<()>,
}

impl Allowance {
    fn new(limit: i64, persisted: i64) -> Self {
        let remaining = if limit < 0 {
            -1
        } else {
            (limit - persisted).max(0)
        };
        Self {
            remaining: AtomicI64::new(remaining),
            reserved: AtomicI64::new(0),
            refill: Mutex::default(),
        }
    }

    fn try_take(&self, amount: i64) -> bool {
        if self.remaining.load(Relaxed) < 0 {
            return true;
        }
        self.reserved
            .try_update(Relaxed, Relaxed, |current| {
                (current >= amount).then(|| current - amount)
            })
            .is_ok()
    }

    fn available(&self) -> bool {
        self.remaining.load(Relaxed) != 0 || self.reserved.load(Relaxed) > 0
    }
}

impl RouteQuota {
    fn new(row: RouteQuotaRow) -> Self {
        Self {
            owner: row.owner,
            path: row.path,
            revision: row.revision,
            relay_after: row.relay_after,
            ingress: Allowance::new(row.ingress_limit, row.ingress_reserved),
            egress: Allowance::new(row.egress_limit, row.egress_reserved),
        }
    }

    /// 排空已授予的直连租约后才允许中继，任一方向用尽后拒绝新流
    pub fn new_rejection(&self) -> Option<&'static str> {
        if crate::history::now_ms() < self.relay_after {
            return Some("硬流量配额等待已有直连授权到期");
        }
        if self.ingress.available() && self.egress.available() {
            None
        } else {
            Some("映射流量配额已用尽")
        }
    }

    /// 数据写出前扣除整帧，未确认的数据库预留不会进入数据面
    pub async fn take(&self, db: &Database, direction: QuotaDirection, bytes: usize) -> Result<()> {
        let amount = i64::try_from(bytes)?;
        if amount == 0 {
            return Ok(());
        }
        let allowance = match direction {
            QuotaDirection::Ingress => &self.ingress,
            QuotaDirection::Egress => &self.egress,
        };
        if allowance.try_take(amount) {
            return Ok(());
        }

        let _guard = allowance.refill.lock().await;
        while !allowance.try_take(amount) {
            // 重新读取累计预留，覆盖上一笔在取消或断线时提交结果未知的情况
            let persisted = db.route_quota(&self.owner, &self.path).await?;
            let Some(row) = persisted.filter(|row| row.revision == self.revision) else {
                anyhow::bail!("映射流量配额已变更");
            };
            let remaining = match direction {
                QuotaDirection::Ingress => (row.ingress_limit - row.ingress_reserved).max(0),
                QuotaDirection::Egress => (row.egress_limit - row.egress_reserved).max(0),
            };
            allowance.remaining.store(remaining, Relaxed);
            let cached = allowance.reserved.load(Relaxed);
            ensure!(
                remaining > 0 && amount <= remaining + cached,
                "映射流量配额已用尽"
            );
            let request = amount.max(ALLOCATION).min(remaining);
            ensure!(
                db.reserve_route_quota(&self.owner, &self.path, self.revision, direction, request)
                    .await?,
                "映射流量配额已变更或已用尽"
            );
            // 只有预留正式提交后才允许其他任务领取，掉电时整批按已消耗处理
            allowance.reserved.fetch_add(request, Relaxed);
            allowance.remaining.store(remaining - request, Relaxed);
        }
        Ok(())
    }
}

impl State {
    pub async fn route_quota(&self, owner: &str, path: &str) -> Option<Arc<RouteQuota>> {
        self.route_quotas
            .read()
            .await
            .get(owner)?
            .get(path)
            .cloned()
    }

    /// 调用方协调配置写入与旧连接撤权；无限额线路无需分配数据面状态
    pub async fn publish_route_quota(&self, row: RouteQuotaRow) {
        let mut all = self.route_quotas.write().await;
        if row.ingress_limit < 0 && row.egress_limit < 0 {
            if let Some(routes) = all.get_mut(&row.owner) {
                routes.remove(&row.path);
                if routes.is_empty() {
                    all.remove(&row.owner);
                }
            }
        } else {
            all.entry(row.owner.clone())
                .or_default()
                .insert(row.path.clone(), Arc::new(RouteQuota::new(row)));
        }
    }

    /// 原生和设备入口开始接收连接前恢复配额；未领取完的上代额度不会重发
    pub async fn restore_route_quotas(&self) -> Result<()> {
        let (mut owner, mut path) = (String::new(), String::new());
        loop {
            let entries = self.db.route_quota_page(&owner, &path).await?;
            if entries.is_empty() {
                return Ok(());
            }
            for row in entries {
                owner.clone_from(&row.owner);
                path.clone_from(&row.path);
                self.publish_route_quota(row).await;
            }
        }
    }
}
