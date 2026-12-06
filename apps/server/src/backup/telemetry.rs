//! 提供固定基数的备份指标，运行耗时仅保存在当前进程内。

use super::catalog::{Catalog, Status};
use std::time::Duration;
use tunnel_storage::Database;
use uuid::Uuid;

/// 最近一次完成并写入归档索引的任务耗时。
#[derive(Default)]
pub(crate) struct Timing(std::sync::Mutex<Option<(Uuid, Duration)>>);

impl Timing {
    /// 在索引写入后更新最近一次尝试的单调时钟耗时。
    pub(crate) fn finished(&self, id: Uuid, elapsed: Duration) {
        if let Ok(mut last) = self.0.lock() {
            *last = Some((id, elapsed));
        }
    }

    fn elapsed_for(&self, id: Uuid) -> Option<u64> {
        let (measured, elapsed) = (*self.0.lock().ok()?)?;
        (measured == id).then_some(elapsed.as_secs())
    }
}

/// 只读备份状态摘要，省略归档名称、连接地址与凭据。
#[derive(Clone, Copy)]
pub(crate) struct Snapshot {
    pub scheduled: bool,
    pub storage_configured: bool,
    pub running: bool,
    pub last_success: u64,
    pub last_failed: bool,
    pub last_duration: Option<u64>,
}

impl Snapshot {
    /// 从持久目录获取任务状态，通过任务标识匹配本进程的耗时采样。
    pub(crate) async fn read(database: &Database, timing: &Timing) -> anyhow::Result<Self> {
        let catalog = Catalog::load(database).await?;
        let objects = || {
            catalog
                .records
                .iter()
                .rev()
                .filter(|row| row.object_storage().is_some())
        };
        let last = objects().find(|row| row.status != Status::Running);
        Ok(Self {
            scheduled: catalog.settings.enabled,
            storage_configured: catalog.settings.can_archive(),
            running: objects().any(|row| row.status == Status::Running),
            last_success: objects()
                .find(|row| row.status == Status::Completed)
                .map_or(0, |row| row.created_at.max(0) as u64),
            last_failed: last.is_some_and(|row| row.status == Status::Failed),
            last_duration: last.and_then(|row| timing.elapsed_for(row.id)),
        })
    }
}
