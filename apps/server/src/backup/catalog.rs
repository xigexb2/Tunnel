//! 独立于被备份数据库持久化策略、执行记录与完整性摘要。

use super::s3;
use anyhow::{Context, Result, ensure};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use tunnel_management::backup::{
    BackupDestination, BackupSchedule, BackupSettingsUpdate, BackupStorage,
};
use uuid::Uuid;

mod crypto;

const MAX_RECORDS: usize = 2048;

#[derive(Clone, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Catalog {
    pub settings: Settings,
    pub records: Vec<Record>,
    pub restore: Option<Restore>,
    pub last_scheduled: Option<NaiveDate>,
}

impl Catalog {
    pub(super) fn load(root: &Path) -> Result<Self> {
        let Some(payload) = crypto::load(root)? else {
            return Ok(Self::default());
        };
        let catalog: Self = serde_json::from_slice(&payload)?;
        ensure!(catalog.records.len() <= MAX_RECORDS, "备份记录数量超过上限");
        Ok(catalog)
    }

    pub(super) fn save(&self, root: &Path) -> Result<()> {
        ensure!(self.records.len() <= MAX_RECORDS, "备份记录数量超过上限");
        crypto::save(root, zeroize::Zeroizing::new(serde_json::to_vec(self)?))
    }

    pub(super) fn busy(&self) -> bool {
        self.records
            .iter()
            .any(|item| item.status == Status::Running)
            || self
                .restore
                .as_ref()
                .is_some_and(|item| item.status == Status::Running)
    }

    pub(super) fn snapshot(&self) -> Value {
        json!({
            "settings": self.settings.public(),
            "records": self.records.iter().rev().map(Record::public).collect::<Vec<_>>(),
            "restore": self.restore,
        })
    }

    pub(super) fn record_mut(&mut self, id: Uuid) -> Result<&mut Record> {
        self.records
            .iter_mut()
            .find(|item| item.id == id)
            .context("备份不存在")
    }
}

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
            storage: BackupStorage::Local,
            s3: None,
        }
    }
}

impl Settings {
    pub(super) fn public(&self) -> Value {
        let s3 = self.s3.as_ref().map(|s3| {
            json!({
                "endpoint": s3.endpoint, "region": s3.region, "bucket": s3.bucket,
                "prefix": s3.prefix, "access_key_id": s3.access_key_id, "path_style": s3.path_style,
                "secret_configured": !s3.secret_access_key.is_empty(),
            })
        });
        json!({
            "enabled": self.enabled, "hour": self.hour, "minute": self.minute,
            "timezone": self.timezone, "retention_days": self.retention_days,
            "storage": self.storage, "s3": s3,
        })
    }

    pub(super) fn apply(&mut self, update: BackupSettingsUpdate) -> Result<()> {
        match update {
            BackupSettingsUpdate::Full(schedule, destination) => {
                self.set_destination(destination)?;
                self.set_schedule(schedule);
            }
            BackupSettingsUpdate::Schedule(schedule) => self.set_schedule(schedule),
            BackupSettingsUpdate::Storage(destination) => {
                if destination.storage == BackupStorage::Local && destination.s3.is_none() {
                    // 切换到本地存储时保留已保存的 S3 配置。
                    self.storage = BackupStorage::Local;
                } else {
                    self.set_destination(destination)?;
                }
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
            destination.storage != BackupStorage::S3 || destination.s3.is_some(),
            "请先配置 S3 存储"
        );
        self.s3 = destination
            .s3
            .map(|input| super::service::s3_config(input, self.s3.as_ref()))
            .transpose()?;
        self.storage = destination.storage;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Running,
    Completed,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Trigger {
    Manual,
    Scheduled,
}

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

    pub(super) fn fail(&mut self, message: &str) {
        self.status = Status::Failed;
        self.error = Some(message.to_owned());
    }

    pub(super) fn object(&self) -> String {
        format!("{}.tar.gz", self.id)
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Restore {
    pub id: Uuid,
    pub status: Status,
    pub error: Option<String>,
}
