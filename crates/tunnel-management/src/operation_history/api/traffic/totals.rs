//! 历史流量筛选范围的完整合计。

use super::ReportSelection;
use tunnel_session::State;
use tunnel_storage::history::{ReportFilter, ReportTotals};

pub(super) async fn report(
    state: &State,
    selection: &ReportSelection,
) -> anyhow::Result<ReportTotals> {
    state
        .db
        .flow_report_totals(ReportFilter {
            period: &selection.period,
            scope: selection.owner.as_deref(),
            device: selection.device.as_deref(),
            dimension: selection.dimension,
            resource: selection.resource.as_deref(),
            keyword_pattern: selection.keyword_pattern.as_deref(),
            direct: selection.direct,
            from: selection.from,
            until: selection.until,
            order: selection.order,
            after: None,
            limit: 0,
        })
        .await
}
