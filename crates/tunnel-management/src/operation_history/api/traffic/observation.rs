//! 描述报表可观测到的直连上报与本机中继采集进度。

use serde::Serialize;
use std::sync::atomic::Ordering::Relaxed;
use tunnel_session::history::{History, now_ms};
use tunnel_storage::history::ReportRow;

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Reporting {
    GatewayObserved,
    EndpointReported,
    EndpointUnsettled,
    EndpointUnreported,
}

impl Reporting {
    pub(super) fn from_row(row: &ReportRow, direct: bool) -> Self {
        match (direct, row.unsettled > 0, row.has_recorded_bytes(direct)) {
            (false, _, _) => Self::GatewayObserved,
            (true, false, _) => Self::EndpointReported,
            (true, true, true) => Self::EndpointUnsettled,
            (true, true, false) => Self::EndpointUnreported,
        }
    }

    pub(super) const fn direct_csv_label(self) -> &'static str {
        match self {
            Self::GatewayObserved => "网关观测",
            Self::EndpointReported => "已收到上报",
            Self::EndpointUnsettled => "已收到上报，有未结算连接",
            Self::EndpointUnreported => "缺少流量上报",
        }
    }
}

#[derive(Serialize)]
pub(super) struct Collection {
    observed_at: i64,
    last_completed_at: Option<i64>,
    scan_age_ms: Option<i64>,
    pending_batch_age_ms: Option<i64>,
}

pub(super) fn collection(history: &History) -> Collection {
    let pending = history.flow_pending_at_ms.load(Relaxed);
    let started = history.flow_scan_started_at_ms.load(Relaxed);
    let completed = history.flow_scan_completed_at_ms.load(Relaxed);
    let now = now_ms();
    let age = |timestamp| (timestamp > 0).then(|| now.saturating_sub(timestamp).max(0));
    Collection {
        observed_at: now,
        last_completed_at: (completed > 0).then_some(completed),
        scan_age_ms: age(started),
        pending_batch_age_ms: age(pending),
    }
}
