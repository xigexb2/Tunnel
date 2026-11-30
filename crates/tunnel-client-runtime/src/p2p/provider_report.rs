//! 只有提供端独立生成的累计样本才进入核对补报队列。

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
}

impl<'a> Context<'a> {
    pub(super) fn new(config: &'a Config, access_id: Uuid, until: i64) -> Self {
        Self {
            config,
            access_id,
            until,
        }
    }
}

pub(super) async fn persist(
    report: Option<&Context<'_>>,
    counts: (u64, u64),
    final_sample: bool,
) -> Option<PathBuf> {
    let report = report?;
    if !final_sample && counts == (0, 0) {
        return None;
    }
    report_queue::persist_sample(
        report.config,
        report.access_id,
        report.until,
        counts,
        Some(final_sample),
    )
    .await
}

pub(super) async fn checkpoint(report: Option<&Context<'_>>, counters: &Counts) {
    let Some(report) = report else {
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
