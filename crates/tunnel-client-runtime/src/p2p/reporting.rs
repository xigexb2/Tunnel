//! 按参与方持续保存累计水位，异常退出后的检查点保持部分状态。

use super::{report_queue, traffic::Counts};
use std::{future::pending, path::PathBuf};
use tokio::time::{Instant, MissedTickBehavior, interval_at};
use tunnel_device_identity::Config;
use tunnel_protocol::p2p::TRAFFIC_INTERVAL;
use uuid::Uuid;

pub(super) struct Context<'a> {
    config: &'a Config,
    access_id: Uuid,
    until: i64,
    side: Side,
}

#[derive(Clone, Copy)]
enum Side {
    Provider,
    Visitor { checkpoint: bool },
}

impl<'a> Context<'a> {
    pub(super) fn provider(config: &'a Config, access_id: Uuid, until: i64) -> Self {
        Self {
            config,
            access_id,
            until,
            side: Side::Provider,
        }
    }

    pub(super) fn visitor(
        config: &'a Config,
        access_id: Uuid,
        until: i64,
        checkpoint: bool,
    ) -> Self {
        Self {
            config,
            access_id,
            until,
            side: Side::Visitor { checkpoint },
        }
    }

    fn can_checkpoint(&self) -> bool {
        !matches!(self.side, Side::Visitor { checkpoint: false })
    }
}

pub(super) async fn persist(
    report: Option<&Context<'_>>,
    counts: (u64, u64),
    final_sample: bool,
) -> Option<PathBuf> {
    let report = report?;
    if !final_sample && (!report.can_checkpoint() || counts == (0, 0)) {
        return None;
    }
    report_queue::persist_sample(
        report.config,
        report.access_id,
        report.until,
        counts,
        match report.side {
            Side::Provider => report_queue::Sample::Provider { final_sample },
            Side::Visitor { .. } => report_queue::Sample::Visitor { final_sample },
        },
    )
    .await
}

pub(super) async fn checkpoint(report: Option<&Context<'_>>, counters: &Counts) {
    let Some(report) = report.filter(|context| context.can_checkpoint()) else {
        return pending().await;
    };
    let mut sample = interval_at(Instant::now() + TRAFFIC_INTERVAL, TRAFFIC_INTERVAL);
    sample.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last = (0, 0);
    loop {
        sample.tick().await;
        let counts = counters.snapshot();
        if counts != last && persist(Some(report), counts, false).await.is_some() {
            last = counts;
        }
    }
}
