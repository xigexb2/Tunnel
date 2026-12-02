//! 管理 API 的有界时间分桶，仅记录响应状态和耗时。

use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

use super::{BUCKET_SECONDS, RETAINED_BUCKETS, Window};

const LATENCY_BOUNDS_MS: [u64; 6] = [100, 200, 500, 1000, 2000, 5000];

#[derive(Clone, Default)]
struct Counts {
    requests: u64,
    success: u64,
    client_errors: u64,
    server_errors: u64,
}

#[derive(Clone, Default)]
struct Bucket {
    number: u64,
    counts: Counts,
    latency: [u64; LATENCY_BOUNDS_MS.len() + 1],
    duration_micros: u64,
    peak_micros: u64,
    errors: BTreeMap<u16, u64>,
}

#[derive(Default)]
pub(super) struct Requests(VecDeque<Bucket>);

#[derive(Serialize)]
pub(super) struct RequestReport {
    total: u64,
    success: u64,
    client_errors: u64,
    server_errors: u64,
    avg_ms: Option<f64>,
    peak_ms: Option<f64>,
    p50_ms: Option<f64>,
    p95_ms: Option<f64>,
    p99_ms: Option<f64>,
    histogram: Vec<HistogramRow>,
    statuses: Vec<StatusRow>,
    trend: Vec<RequestPoint>,
    bucket_seconds: u64,
}

#[derive(Serialize)]
struct HistogramRow {
    upper_ms: Option<u64>,
    count: u64,
}

#[derive(Serialize)]
struct StatusRow {
    status: u16,
    count: u64,
}

#[derive(Default, Serialize)]
struct RequestPoint {
    at_ms: i64,
    requests: u64,
    client_errors: u64,
    server_errors: u64,
}

impl Requests {
    pub(super) fn record(&mut self, elapsed_secs: u64, status: u16, micros: u64) {
        let number = elapsed_secs / BUCKET_SECONDS;
        while self
            .0
            .front()
            .is_some_and(|bucket| number - bucket.number >= RETAINED_BUCKETS)
        {
            self.0.pop_front();
        }
        if self.0.back().is_none_or(|sample| sample.number != number) {
            self.0.push_back(Bucket {
                number,
                ..Bucket::default()
            });
        }
        if let Some(bucket) = self.0.back_mut() {
            bucket.counts.requests += 1;
            match status {
                200..=299 => bucket.counts.success += 1,
                400..=499 => bucket.counts.client_errors += 1,
                500..=599 => bucket.counts.server_errors += 1,
                _ => {}
            }
            if (400..600).contains(&status) {
                *bucket.errors.entry(status).or_default() += 1;
            }
            let index = LATENCY_BOUNDS_MS.partition_point(|upper| micros > upper * 1000);
            bucket.latency[index] += 1;
            bucket.duration_micros = bucket.duration_micros.saturating_add(micros);
            bucket.peak_micros = bucket.peak_micros.max(micros);
        }
    }

    pub(super) fn snapshot(&self, window: &Window) -> RequestsSnapshot {
        RequestsSnapshot(
            self.0
                .iter()
                .rev()
                .take_while(|bucket| bucket.number >= window.first_bucket)
                .cloned()
                .collect(),
        )
    }
}

pub(super) struct RequestsSnapshot(Vec<Bucket>);

impl RequestsSnapshot {
    pub(super) fn report(self, window: &Window) -> RequestReport {
        let mut aggregate = Bucket::default();
        let mut trend: Vec<_> = window
            .points()
            .map(|at_ms| RequestPoint {
                at_ms,
                ..RequestPoint::default()
            })
            .collect();
        for bucket in self.0 {
            let point = &mut trend[window.point_index(bucket.number)];
            point.requests += bucket.counts.requests;
            point.client_errors += bucket.counts.client_errors;
            point.server_errors += bucket.counts.server_errors;
            aggregate.counts.requests += bucket.counts.requests;
            aggregate.counts.success += bucket.counts.success;
            aggregate.counts.client_errors += bucket.counts.client_errors;
            aggregate.counts.server_errors += bucket.counts.server_errors;
            aggregate.duration_micros = aggregate
                .duration_micros
                .saturating_add(bucket.duration_micros);
            aggregate.peak_micros = aggregate.peak_micros.max(bucket.peak_micros);
            for (combined, count) in aggregate.latency.iter_mut().zip(bucket.latency) {
                *combined += count;
            }
            for (status, count) in bucket.errors {
                *aggregate.errors.entry(status).or_default() += count;
            }
        }
        if aggregate.counts.requests == 0 {
            trend.clear();
        }
        let count = aggregate.counts.requests;
        let percentile = |fraction: u64| -> Option<f64> {
            if count == 0 {
                return None;
            }
            let target = count.saturating_mul(fraction).div_ceil(100);
            let mut cumulative = 0;
            let index = aggregate.latency.iter().position(|value| {
                cumulative += value;
                cumulative >= target
            })?;
            let micros = LATENCY_BOUNDS_MS
                .get(index)
                .map_or(aggregate.peak_micros, |limit| limit * 1000)
                .min(aggregate.peak_micros);
            Some(micros as f64 / 1000.0)
        };
        RequestReport {
            total: count,
            success: aggregate.counts.success,
            client_errors: aggregate.counts.client_errors,
            server_errors: aggregate.counts.server_errors,
            avg_ms: (count != 0).then(|| aggregate.duration_micros as f64 / count as f64 / 1000.0),
            peak_ms: (count != 0).then_some(aggregate.peak_micros as f64 / 1000.0),
            p50_ms: percentile(50),
            p95_ms: percentile(95),
            p99_ms: percentile(99),
            histogram: aggregate
                .latency
                .into_iter()
                .enumerate()
                .map(|(index, count)| HistogramRow {
                    upper_ms: LATENCY_BOUNDS_MS.get(index).copied(),
                    count,
                })
                .collect(),
            statuses: aggregate
                .errors
                .into_iter()
                .map(|(status, count)| StatusRow { status, count })
                .collect(),
            trend,
            bucket_seconds: window.bucket_seconds(),
        }
    }
}
