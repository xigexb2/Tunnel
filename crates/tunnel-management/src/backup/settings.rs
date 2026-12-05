//! 解析并验证全量和分区备份设置。

use super::{BackupError, BackupStorage, S3Settings};
use serde::Deserialize;

pub enum BackupSettingsUpdate {
    Full(BackupSchedule, BackupDestination),
    Schedule(BackupSchedule),
    Storage(BackupDestination),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSchedule {
    pub enabled: bool,
    pub hour: u8,
    pub minute: u8,
    pub timezone: String,
    pub retention_days: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupDestination {
    pub storage: BackupStorage,
    pub s3: Option<S3Settings>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum SettingsInput {
    Section(SectionInput),
    Full(FullInput),
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase", tag = "section")]
pub(super) enum SectionInput {
    Schedule(BackupSchedule),
    Storage(BackupDestination),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FullInput {
    enabled: bool,
    hour: u8,
    minute: u8,
    timezone: String,
    retention_days: u16,
    storage: BackupStorage,
    s3: Option<S3Settings>,
}

impl SettingsInput {
    pub(super) fn validate(self) -> Result<BackupSettingsUpdate, BackupError> {
        match self {
            Self::Section(SectionInput::Schedule(schedule)) => {
                schedule.validate()?;
                Ok(BackupSettingsUpdate::Schedule(schedule))
            }
            Self::Section(SectionInput::Storage(destination)) => {
                destination.validate()?;
                Ok(BackupSettingsUpdate::Storage(destination))
            }
            Self::Full(input) => {
                let schedule = BackupSchedule {
                    enabled: input.enabled,
                    hour: input.hour,
                    minute: input.minute,
                    timezone: input.timezone,
                    retention_days: input.retention_days,
                };
                let destination = BackupDestination {
                    storage: input.storage,
                    s3: input.s3,
                };
                schedule.validate()?;
                destination.validate()?;
                Ok(BackupSettingsUpdate::Full(schedule, destination))
            }
        }
    }
}

impl BackupSchedule {
    fn validate(&self) -> Result<(), BackupError> {
        if self.hour > 23
            || self.minute > 59
            || !(1..=365).contains(&self.retention_days)
            || self.timezone.parse::<chrono_tz::Tz>().is_err()
        {
            return Err(BackupError::Invalid("备份时间、时区或保留天数无效"));
        }
        Ok(())
    }
}

impl BackupDestination {
    fn validate(&self) -> Result<(), BackupError> {
        if self.storage == BackupStorage::S3 && self.s3.is_none() {
            return Err(BackupError::Invalid("选择 S3 存储时须提供存储配置"));
        }
        Ok(())
    }
}
