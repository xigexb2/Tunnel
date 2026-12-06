//! 在数据库运行状态中持久化备份策略、归档索引与完整性摘要。

use super::s3;
use anyhow::{Context, Result, ensure};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tunnel_management::backup::{
    BackupDestination, BackupSchedule, BackupSettingsUpdate, BackupStorage,
};
use tunnel_storage::Database;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) const NAMESPACE: &str = "backup";
pub(super) const KEY: &str = "catalog";

const MAX_RECORDS: usize = 2048;

/// 当前卷的备份策略、归档索引和唯一恢复任务状态
#[derive(Clone, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Catalog {
    pub settings: Settings,
    pub records: Vec<Record>,
    pub restore: Option<Restore>,
    pub last_scheduled: Option<NaiveDate>,
    pub schedule_changed_at: Option<chrono::DateTime<Utc>>,
}

impl Catalog {
    /// 解码数据库中的索引，尚未设置时使用默认策略。
    pub(super) fn decode(payload: Option<&[u8]>) -> Result<Self> {
        let Some(payload) = payload else {
            return Ok(Self::default());
        };
        let catalog: Self = serde_json::from_slice(payload)?;
        ensure!(catalog.records.len() <= MAX_RECORDS, "备份记录数量超过上限");
        Ok(catalog)
    }

    /// 直接读取数据库索引，HTTP 请求取消后仍可观察已提交的变更。
    pub(super) async fn load(db: &Database) -> Result<Self> {
        let payload = db.runtime_value(NAMESPACE, KEY).await?.map(Zeroizing::new);
        Self::decode(payload.as_deref().map(Vec::as_slice))
    }

    /// 使用维护连接读取当前数据库实际包含的索引。
    pub(super) async fn load_locked(
        db: &mut tunnel_storage::maintenance::MaintenanceGuard,
    ) -> Result<Self> {
        let payload = db.backup_catalog().await?.map(Zeroizing::new);
        Self::decode(payload.as_deref().map(Vec::as_slice))
    }

    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(self.records.len() <= MAX_RECORDS, "备份记录数量超过上限");
        Ok(Zeroizing::new(serde_json::to_vec(self)?))
    }

    /// 提交数据库索引，提交期间临时序列化凭据随缓冲区清零。
    pub(super) async fn save(&self, db: &Database) -> Result<()> {
        db.set_runtime_value(NAMESPACE, KEY, &self.encode()?).await
    }

    /// 判断是否已有运行中的备份或恢复任务
    pub(super) fn busy(&self) -> bool {
        self.records
            .iter()
            .any(|item| item.status == Status::Running)
            || self
                .restore
                .as_ref()
                .is_some_and(|item| item.status == Status::Running)
    }

    /// 生成面向管理端的目录视图，隐藏存储凭据
    pub(super) fn snapshot(&self) -> Value {
        json!({
            "settings": self.settings.public(),
            "records": self.records.iter().rev().map(Record::public).collect::<Vec<_>>(),
            "restore": self.restore,
        })
    }

    /// 按任务标识定位归档记录，缺失时阻止更新
    pub(super) fn record_mut(&mut self, id: Uuid) -> Result<&mut Record> {
        self.records
            .iter_mut()
            .find(|item| item.id == id)
            .context("备份不存在")
    }
}

/// 持久化定时调度与归档目标，历史任务另行固定存储配置
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub enabled: bool,
    pub hour: u8,
    pub minute: u8,
    pub timezone: String,
    pub retention_days: u16,
    pub storage: BackupStorage,
    pub s3: Option<s3::Config>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            hour: 0,
            minute: 0,
            timezone: "Asia/Shanghai".into(),
            retention_days: 7,
            storage: BackupStorage::S3,
            s3: None,
        }
    }
}

impl Settings {
    /// 只有已配置的 S3 目标才能接收新归档。
    pub(super) fn can_archive(&self) -> bool {
        self.storage == BackupStorage::S3 && self.s3.is_some()
    }

    /// 返回可向管理端展示的策略和凭据存在状态
    pub(super) fn public(&self) -> Value {
        let s3 = self.s3.as_ref().filter(|_| self.can_archive()).map(|s3| {
            json!({
                "endpoint": s3.endpoint, "region": s3.region, "bucket": s3.bucket,
                "prefix": s3.prefix, "access_key_id": s3.access_key_id,
                "path_style": s3::addressing::path_style(&s3.endpoint, &s3.bucket, s3.path_style),
                "secret_configured": !s3.secret_access_key.is_empty(),
            })
        });
        json!({
            "enabled": self.enabled, "hour": self.hour, "minute": self.minute,
            "timezone": self.timezone, "retention_days": self.retention_days,
            "storage": BackupStorage::S3, "s3": s3,
        })
    }

    /// 校验调度及保留策略并应用管理端设置
    pub(super) fn apply(&mut self, update: BackupSettingsUpdate) -> Result<()> {
        match update {
            BackupSettingsUpdate::Full(schedule, destination) => {
                self.set_destination(destination)?;
                self.set_schedule(schedule);
            }
            BackupSettingsUpdate::Schedule(schedule) => self.set_schedule(schedule),
            BackupSettingsUpdate::Storage(destination) => {
                self.set_destination(destination)?;
            }
        }
        Ok(())
    }

    fn set_schedule(&mut self, schedule: BackupSchedule) {
        self.enabled = schedule.enabled;
        self.hour = schedule.hour;
        self.minute = schedule.minute;
        self.timezone = schedule.timezone;
        self.retention_days = schedule.retention_days;
    }

    fn set_destination(&mut self, destination: BackupDestination) -> Result<()> {
        ensure!(
            destination.storage == BackupStorage::S3 && destination.s3.is_some(),
            "备份仅支持已配置的 S3 对象存储"
        );
        self.s3 = destination
            .s3
            .map(|input| super::service::s3_config(input, self.s3.as_ref()))
            .transpose()?;
        self.storage = destination.storage;
        Ok(())
    }
}

/// 维护任务在备份目录中的可持久化状态
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Running,
    Completed,
    Failed,
}

/// 区分定时调度与人工触发，以便追踪任务来源
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Trigger {
    Manual,
    Scheduled,
}

/// 一个归档任务的状态、固定存储目标和完整性元数据
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub id: Uuid,
    pub filename: String,
    pub created_at: i64,
    pub size: u64,
    pub storage: BackupStorage,
    pub s3: Option<s3::Config>,
    pub trigger: Trigger,
    pub status: Status,
    pub error: Option<String>,
    pub sha256: Option<String>,
}

impl Record {
    /// 历史记录只有使用 S3 的归档可由管理接口操作。
    pub(super) fn object_storage(&self) -> Option<&s3::Config> {
        self.s3
            .as_ref()
            .filter(|_| self.storage == BackupStorage::S3)
    }

    /// 创建运行中的备份记录，并固定实际使用的存储配置
    pub(super) fn new(trigger: Trigger, settings: &Settings) -> Self {
        let id = Uuid::new_v4();
        let now = Utc::now();
        Self {
            id,
            filename: format!("tunnel-{}-{id}.tar.gz", now.format("%Y%m%dT%H%M%SZ")),
            created_at: now.timestamp(),
            size: 0,
            storage: settings.storage,
            s3: settings
                .s3
                .clone()
                .filter(|_| settings.storage == BackupStorage::S3),
            trigger,
            status: Status::Running,
            error: None,
            sha256: None,
        }
    }

    /// 生成可展示的归档记录，隐藏远端连接凭据
    pub(super) fn public(&self) -> Value {
        let mut value = json!({
            "id": self.id, "filename": self.filename, "created_at": self.created_at,
            "size": self.size, "storage": self.storage, "trigger": self.trigger, "status": self.status,
        });
        if let Some(error) = &self.error {
            value["error"] = json!(error);
        }
        value
    }

    /// 将未完成归档登记为失败并记录可展示的错误
    pub(super) fn fail(&mut self, message: &str) {
        self.status = Status::Failed;
        self.error = Some(message.to_owned());
    }

    /// 由任务标识派生归档名，避免接受来自请求的文件路径
    pub(super) fn object(&self) -> String {
        format!("{}.tar.gz", self.id)
    }
}

/// 与归档标识关联的当前恢复任务及可展示的结果
#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Restore {
    pub id: Uuid,
    pub status: Status,
    pub error: Option<String>,
}
