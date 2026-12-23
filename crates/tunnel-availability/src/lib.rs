#![forbid(unsafe_code)]

//! 可用性探测、状态变化和故障时间线的有界内存模型。

use serde::{Deserialize, Serialize};
use std::{collections::VecDeque, time::Duration};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum AvailabilityStatus {
    Unknown,
    Up,
    Degraded,
    Down,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProbeSample {
    pub at_unix: i64,
    pub status: AvailabilityStatus,
    pub latency_ms: Option<u32>,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Incident {
    pub id: Uuid,
    pub started_unix: i64,
    pub ended_unix: Option<i64>,
    pub status: AvailabilityStatus,
    pub cause: String,
    pub samples: u32,
}

pub struct Timeline {
    max_samples: usize,
    max_incidents: usize,
    samples: VecDeque<ProbeSample>,
    incidents: VecDeque<Incident>,
    current: AvailabilityStatus,
}

impl Timeline {
    pub fn new(max_samples: usize, max_incidents: usize) -> Self {
        Self {
            max_samples: max_samples.max(1),
            max_incidents: max_incidents.max(1),
            samples: VecDeque::new(),
            incidents: VecDeque::new(),
            current: AvailabilityStatus::Unknown,
        }
    }
    pub fn record(&mut self, sample: ProbeSample) {
        while self.samples.len() >= self.max_samples {
            self.samples.pop_front();
        }
        let changed = sample.status != self.current;
        self.samples.push_back(sample.clone());
        if changed {
            if self.current == AvailabilityStatus::Unknown
                && sample.status == AvailabilityStatus::Up
            {
                // 首次成功探测只是建立基线，不能生成一条虚假的故障事件。
                self.current = sample.status;
            } else {
                self.transition(sample);
            }
        } else if let Some(incident) = self
            .incidents
            .back_mut()
            .filter(|incident| incident.ended_unix.is_none())
        {
            incident.samples = incident.samples.saturating_add(1);
        }
    }
    pub fn current(&self) -> AvailabilityStatus {
        self.current
    }
    pub fn samples(&self) -> impl Iterator<Item = &ProbeSample> {
        self.samples.iter()
    }
    pub fn incidents(&self) -> impl Iterator<Item = &Incident> {
        self.incidents.iter()
    }
    fn transition(&mut self, sample: ProbeSample) {
        if let Some(previous) = self
            .incidents
            .back_mut()
            .filter(|incident| incident.ended_unix.is_none())
        {
            previous.ended_unix = Some(sample.at_unix);
        }
        while self.incidents.len() >= self.max_incidents {
            self.incidents.pop_front();
        }
        self.incidents.push_back(Incident {
            id: Uuid::new_v4(),
            started_unix: sample.at_unix,
            ended_unix: None,
            status: sample.status,
            cause: sample.detail,
            samples: 1,
        });
        self.current = sample.status;
    }
}

pub fn availability_percent(samples: &[ProbeSample], window: Duration) -> f64 {
    if samples.len() < 2 || window.is_zero() {
        return 0.0;
    }
    let end = samples.last().map_or(0, |sample| sample.at_unix);
    let start = end.saturating_sub(window.as_secs() as i64);
    let mut total = 0u64;
    let mut up = 0u64;
    for pair in samples.windows(2) {
        let left = pair[0].at_unix.max(start);
        let right = pair[1].at_unix.min(end);
        if right <= left {
            continue;
        }
        let duration = (right - left) as u64;
        total = total.saturating_add(duration);
        if pair[0].status == AvailabilityStatus::Up {
            up = up.saturating_add(duration);
        }
    }
    if total == 0 {
        0.0
    } else {
        (up as f64) * 100.0 / (total as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::{AvailabilityStatus, ProbeSample, Timeline};

    fn sample(at_unix: i64, status: AvailabilityStatus) -> ProbeSample {
        ProbeSample {
            at_unix,
            status,
            latency_ms: Some(10),
            detail: String::from("probe"),
        }
    }

    #[test]
    fn counts_samples_in_open_incident() {
        let mut timeline = Timeline::new(8, 8);
        timeline.record(sample(1, AvailabilityStatus::Down));
        timeline.record(sample(2, AvailabilityStatus::Down));
        assert_eq!(
            timeline.incidents().next().map(|item| item.samples),
            Some(2)
        );
    }

    #[test]
    fn closes_incident_after_recovery() {
        let mut timeline = Timeline::new(8, 8);
        timeline.record(sample(1, AvailabilityStatus::Down));
        timeline.record(sample(2, AvailabilityStatus::Up));
        let incidents: Vec<_> = timeline.incidents().collect();
        assert_eq!(incidents[0].ended_unix, Some(2));
        assert_eq!(timeline.current(), AvailabilityStatus::Up);
    }
}
