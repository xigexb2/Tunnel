//! 独立于被备份数据库持久化策略、执行记录与完整性摘要。

use super::s3;
use anyhow::{Context, Result, ensure};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, path::Path};
use tunnel_management::backup::{BackupSettings, BackupStorage};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_RECORDS: usize = 2048;
const CATALOG_LIMIT: u64 = 16 * 1024 * 1024;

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
        let path = root.join("catalog.json");
        if !crate::secret_storage::exists(&path)? {
            return Ok(Self::default());
        }
        let info = fs::symlink_metadata(&path)?;
        ensure!(
            info.is_file() && info.len() <= CATALOG_LIMIT,
            "备份目录索引格式无效"
        );
        Ok(serde_json::from_slice(&Zeroizing::new(fs::read(path)?))?)
    }

    pub(super) fn save(&self, root: &Path) -> Result<()> {
        ensure!(self.records.len() <= MAX_RECORDS, "备份记录数量超过上限");
        let payload = Zeroizing::new(serde_json::to_vec(self)?);
        ensure!(
            payload.len() as u64 <= CATALOG_LIMIT,
            "备份目录索引超过上限"
        );
        let staged = root.join(".catalog.tmp");
        if crate::secret_storage::exists(&staged)? {
            fs::remove_file(&staged)?;
        }
        tunnel_pki::write_new(&staged, &payload)?;
        fs::rename(staged, root.join("catalog.json"))?;
        crate::secret_storage::sync_directory(root)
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

    pub(super) fn from_input(input: BackupSettings, saved: Option<&s3::Config>) -> Result<Self> {
        let s3 = input
            .s3
            .map(|input| super::service::s3_config(input, saved))
            .transpose()?;
        ensure!(
            input.storage != BackupStorage::S3 || s3.is_some(),
            "请先配置 S3 存储"
        );
        Ok(Self {
            enabled: input.enabled,
            hour: input.hour,
            minute: input.minute,
            timezone: input.timezone,
            retention_days: input.retention_days,
            storage: input.storage,
            s3,
        })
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
