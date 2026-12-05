//! 计算当前本地日期内仍可登记的备份计划。

use super::catalog::Settings;
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use chrono_tz::{GapInfo, Tz};

/// 提取决定定时备份生效时刻的设置字段
pub(super) fn configured(settings: &Settings) -> (bool, u8, u8, &str) {
    (
        settings.enabled,
        settings.hour,
        settings.minute,
        &settings.timezone,
    )
}

/// 计算当前应登记的本地自然日，同一天已登记时返回空值
pub(super) fn due_day(
    settings: &Settings,
    last_scheduled: Option<NaiveDate>,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Option<NaiveDate> {
    if !settings.enabled {
        return None;
    }
    let timezone: Tz = settings.timezone.parse().ok()?;
    let day = now.with_timezone(&timezone).date_naive();
    if last_scheduled.is_some_and(|previous| previous >= day) {
        return None;
    }
    let local = day.and_hms_opt(settings.hour.into(), settings.minute.into(), 0)?;
    // 回拨时取首次出现，跳时则采用缺口结束后的首个有效时刻。
    let target = timezone
        .from_local_datetime(&local)
        .earliest()
        .or_else(|| GapInfo::new(&local, &timezone)?.end)?;
    let target = target.to_utc();
    (since <= target && target <= now).then_some(day)
}
