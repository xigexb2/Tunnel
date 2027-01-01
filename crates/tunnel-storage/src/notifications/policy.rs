//! 告警阈值、时段和同类投递抑制策略

use anyhow::{Result, ensure};
use chrono::{DateTime, Timelike, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};

use super::NotificationStoreError;

/// 控制告警触发阈值、周期静默及通知合并规则
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulePolicy {
    pub metric: Option<MetricThreshold>,
    /// 域名证书提前告警天数，其他事件不持久化这个字段。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_expiry_days: Option<u32>,
    pub quiet_hours: Option<QuietHours>,
    pub cooldown_secs: u32,
    pub group_by: AlertGroup,
    pub skip_unsent_recovery: bool,
}

/// 指标阈值，比较方式及单位由规则指标确定
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetricThreshold {
    pub trigger: u64,
    pub recovery: u64,
    pub window_secs: u32,
    pub min_samples: u32,
}

/// 按配置时区和时段表计算周期静默
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuietHours {
    pub timezone: String,
    pub start_minute: u16,
    pub end_minute: u16,
}

/// 告警聚合和抑制参数
#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertGroup {
    #[default]
    Resource,
    Rule,
}

impl RulePolicy {
    /// 创建、预览与实际采样使用相同的预警天数。
    pub fn certificate_warning_days(&self) -> u32 {
        self.certificate_expiry_days.unwrap_or(14)
    }

    /// 校验指标、静默时段及分组字段是否适配事件类型
    pub fn validate(&self, event: &str) -> Result<()> {
        ensure!(
            self.certificate_expiry_days.is_none_or(|days| {
                event == "public_domain_certificate_expiry" && (1..=90).contains(&days)
            }),
            NotificationStoreError::Invalid
        );
        let quiet_ok = self.quiet_hours.as_ref().is_none_or(|hours| {
            hours.timezone.len() <= 64
                && hours.timezone.parse::<Tz>().is_ok()
                && hours.start_minute < 1440
                && hours.end_minute < 1440
                && hours.start_minute != hours.end_minute
        });
        let metric_ok = match (event, &self.metric) {
            (event, Some(value)) if Self::is_client_metric(event) => {
                (1..=100).contains(&value.trigger)
                    && value.recovery < value.trigger
                    && (15..=300).contains(&value.window_secs)
                    && value.min_samples <= value.window_secs / 15
            }
            ("gateway_access_failure_rate", Some(value)) => value.valid(100, true),
            ("gateway_active_sessions", Some(value)) => value.valid(1_000_000, false),
            ("gateway_cpu_usage" | "gateway_memory_usage" | "gateway_disk_usage", Some(value)) => {
                value.valid(100, false)
            }
            (
                "gateway_traffic_rate" | "gateway_traffic_volume" | "relay_unavailable",
                Some(value),
            ) => value.valid(1_000_000_000, false),
            (event, None) => !Self::is_runtime_event(event),
            _ => false,
        };
        ensure!(
            quiet_ok && metric_ok && self.cooldown_secs <= 86_400,
            NotificationStoreError::Invalid
        );
        Ok(())
    }

    /// 客户端指标和网关指标共用阈值规则，但只按客户端所属账号授权。
    pub fn is_client_metric(event: &str) -> bool {
        matches!(
            event,
            "client_cpu_usage" | "client_memory_usage" | "client_disk_usage"
        )
    }

    pub fn is_runtime_event(event: &str) -> bool {
        Self::is_client_metric(event)
            || matches!(
                event,
                "gateway_access_failure_rate"
                    | "gateway_active_sessions"
                    | "gateway_traffic_rate"
                    | "gateway_traffic_volume"
                    | "gateway_cpu_usage"
                    | "gateway_memory_usage"
                    | "gateway_disk_usage"
                    | "relay_unavailable"
            )
    }

    pub fn is_admin_event(event: &str) -> bool {
        (Self::is_runtime_event(event) && !Self::is_client_metric(event))
            || matches!(
                event,
                "endpoint_offline"
                    | "endpoint_heartbeat_timeout"
                    | "endpoint_certificate_expiry"
                    | "endpoint_ingress_apply_failed"
                    | "endpoint_ingress_lease_expired"
                    | "endpoint_waf_blocked"
                    | "endpoint_security_blocked"
                    | "endpoint_direct_fallback"
            )
            || matches!(
                event,
                "job_failed"
                    | "gateway_certificate_expiry"
                    | "gateway_rotation_failed"
                    | "flow_collection_delayed"
                    | "database_unavailable"
            )
    }

    /// 在策略时区解释给定时间并判断静默窗口
    pub fn in_quiet_hours(&self, at: i64) -> bool {
        let Some(hours) = &self.quiet_hours else {
            return false;
        };
        let Some(time) = DateTime::<Utc>::from_timestamp(at, 0) else {
            return false;
        };
        let Ok(timezone) = hours.timezone.parse::<Tz>() else {
            return true;
        };
        let time = time.with_timezone(&timezone);
        let minute = (time.hour() * 60 + time.minute()) as u16;
        if hours.start_minute < hours.end_minute {
            (hours.start_minute..hours.end_minute).contains(&minute)
        } else {
            minute >= hours.start_minute || minute < hours.end_minute
        }
    }
}

impl MetricThreshold {
    fn valid(&self, maximum: u64, needs_samples: bool) -> bool {
        (1..=maximum).contains(&self.trigger)
            && self.recovery < self.trigger
            && (15..=300).contains(&self.window_secs)
            && if needs_samples {
                (1..=10_000).contains(&self.min_samples)
            } else {
                self.min_samples == 0
            }
    }
}
