//! 按时间窗口汇总同一网关实例上的中继收发速率。

use serde::Serialize;
use std::{collections::VecDeque, time::Instant};
use tunnel_session::metrics::RuntimeMetrics;

use super::{BUCKET_SECONDS, RETAINED_BUCKETS, Window};

#[derive(Clone, Default, Serialize)]
pub(super) struct Gateway {
    online_devices: usize,
    online_providers: usize,
    active_sessions: u64,
    active_udp_sessions: u64,
    pending_work: usize,
    observed_routes: usize,
    upload_bytes: String,
    download_bytes: String,
    endpoint_total: usize,
    endpoint_online: usize,
    endpoint_offline: usize,
    endpoint_disabled: usize,
    endpoint_upload_bytes: String,
    endpoint_download_bytes: String,
    endpoint_traffic_available: bool,
}

impl From<&RuntimeMetrics> for Gateway {
    fn from(metrics: &RuntimeMetrics) -> Self {
        Self {
            online_devices: metrics.online_devices,
            online_providers: metrics.online_providers,
            active_sessions: metrics.active_sessions,
            active_udp_sessions: metrics.active_udp_sessions,
            pending_work: metrics.pending_work,
            observed_routes: metrics.observed_routes,
            upload_bytes: metrics.upload_bytes.to_string(),
            download_bytes: metrics.download_bytes.to_string(),
            endpoint_total: metrics.endpoint_total,
            endpoint_online: metrics.endpoint_online,
            endpoint_offline: metrics.endpoint_offline,
            endpoint_disabled: metrics.endpoint_disabled,
            endpoint_upload_bytes: metrics.endpoint_upload_bytes.to_string(),
            endpoint_download_bytes: metrics.endpoint_download_bytes.to_string(),
            endpoint_traffic_available: metrics.endpoint_traffic_available,
        }
    }
}

#[derive(Clone, Copy)]
struct RelaySample {
    bucket: u64,
    seconds: f64,
    upload_bytes: u64,
    download_bytes: u64,
}

struct CounterSample {
    time: Instant,
    upload: u64,
    download: u64,
}

#[derive(Default)]
pub(super) struct Throughput {
    last: Option<CounterSample>,
    points: VecDeque<RelaySample>,
}

#[derive(Serialize)]
pub(super) struct ThroughputReport {
    upload_bytes_per_second: Option<f64>,
    download_bytes_per_second: Option<f64>,
    trend: Vec<ThroughputPoint>,
    bucket_seconds: u64,
}

#[derive(Serialize)]
struct ThroughputPoint {
    at_ms: i64,
    upload_bytes_per_second: Option<f64>,
    download_bytes_per_second: Option<f64>,
}

impl Throughput {
    pub(super) fn record(&mut self, started: Instant, time: Instant, metrics: &RuntimeMetrics) {
        let current = CounterSample {
            time,
            upload: metrics.upload_bytes,
            download: metrics.download_bytes,
        };
        let Some(previous) = self.last.replace(current) else {
            return;
        };
        let elapsed = time.duration_since(previous.time).as_secs_f64();
        if elapsed <= 0.0 {
            return;
        }
        let bucket = time.duration_since(started).as_secs() / BUCKET_SECONDS;
        while self
            .points
            .front()
            .is_some_and(|point| bucket - point.bucket >= RETAINED_BUCKETS)
        {
            self.points.pop_front();
        }
        let sample = RelaySample {
            bucket,
            seconds: elapsed,
            upload_bytes: metrics.upload_bytes.saturating_sub(previous.upload),
            download_bytes: metrics.download_bytes.saturating_sub(previous.download),
        };
        if let Some(latest) = self
            .points
            .back_mut()
            .filter(|latest| latest.bucket == bucket)
        {
            latest.seconds += sample.seconds;
            latest.upload_bytes = latest.upload_bytes.saturating_add(sample.upload_bytes);
            latest.download_bytes = latest.download_bytes.saturating_add(sample.download_bytes);
            return;
        }
        self.points.push_back(sample);
    }

    pub(super) fn report(&self, window: &Window) -> ThroughputReport {
        let mut rates = vec![(0.0, 0_u64, 0_u64); window.points().len()];
        let mut any = false;
        for sample in self
            .points
            .iter()
            .rev()
            .take_while(|point| point.bucket >= window.first_bucket)
        {
            if !window.covers(sample.bucket) {
                continue;
            }
            any = true;
            let (elapsed, up, down) = &mut rates[window.point_index(sample.bucket)];
            *elapsed += sample.seconds;
            *up = up.saturating_add(sample.upload_bytes);
            *down = down.saturating_add(sample.download_bytes);
        }
        let trend: Vec<_> = if any {
            window
                .points()
                .zip(rates)
                .map(|(at_ms, (elapsed, up, down))| ThroughputPoint {
                    at_ms,
                    upload_bytes_per_second: (elapsed > 0.0).then(|| up as f64 / elapsed),
                    download_bytes_per_second: (elapsed > 0.0).then(|| down as f64 / elapsed),
                })
                .collect()
        } else {
            Vec::new()
        };
        let latest = self
            .points
            .iter()
            .rev()
            .find(|sample| window.covers(sample.bucket));
        ThroughputReport {
            upload_bytes_per_second: latest
                .map(|sample| sample.upload_bytes as f64 / sample.seconds),
            download_bytes_per_second: latest
                .map(|sample| sample.download_bytes as f64 / sample.seconds),
            trend,
            bucket_seconds: window.bucket_seconds(),
        }
    }
}
