//! 设备确认来自认证控制连接的候选目标。重连后网关会下发同一持久版本。

use std::{collections::HashMap, time::Duration};
use tokio::time::Instant;
use tunnel_protocol::snapshot::{Ack, Command, Stage, Version};

#[derive(Default)]
pub(crate) struct LocalSnapshots {
    entries: HashMap<Version, Entry>,
    assignments: HashMap<String, (Version, String)>,
}

struct Entry {
    target: String,
    expires: Instant,
    applied: bool,
}

impl LocalSnapshots {
    pub(crate) fn confirm(&mut self, command: Command) -> Ack {
        let version = command.version();
        let now = Instant::now();
        self.entries.retain(|_, entry| entry.expires > now);
        let stage = match command {
            Command::Prepare { target, .. }
                if version.revision > 0
                    && tunnel_protocol::validate_target_endpoint(&target).is_ok()
                    && self.prepare(version, &target, now) =>
            {
                Stage::Prepared
            }
            Command::Commit { .. } => match self.entries.get_mut(&version) {
                Some(entry) => {
                    entry.applied = true;
                    Stage::Applied
                }
                _ => Stage::Rejected,
            },
            Command::Install { path, target, .. } => {
                if self.install(path, version, target) {
                    Stage::Applied
                } else {
                    Stage::Rejected
                }
            }
            _ => Stage::Rejected,
        };
        Ack { version, stage }
    }

    /// 当前控制代次的持久配置按路径覆写，以同一版本安全重放。
    fn install(&mut self, path: String, version: Version, target: Option<String>) -> bool {
        if version.operation_id.is_nil()
            || version.revision <= 0
            || tunnel_protocol::validate_path(&path).is_err()
            || target
                .as_deref()
                .is_some_and(|target| tunnel_protocol::validate_target_endpoint(target).is_err())
        {
            return false;
        }
        if let Some((previous, previous_target)) = self.assignments.get(&path) {
            if previous.revision >= version.revision {
                return *previous == version && target.as_ref() == Some(previous_target);
            }
        } else if target.is_some() && self.assignments.len() >= 4096 {
            return false;
        }
        if let Some(target) = target {
            self.assignments.insert(path, (version, target));
        } else {
            self.assignments.remove(&path);
        }
        true
    }

    fn prepare(&mut self, version: Version, target: &str, now: Instant) -> bool {
        let expires = now + Duration::from_secs(30);
        if let Some(entry) = self.entries.get_mut(&version) {
            if entry.target != target {
                return false;
            }
            entry.expires = expires;
            return true;
        }
        if self.entries.len() >= 64 {
            let oldest = self
                .entries
                .iter()
                .filter(|(_, entry)| entry.applied)
                .min_by_key(|(_, entry)| entry.expires)
                .map(|(version, _)| *version);
            let Some(oldest) = oldest else { return false };
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            version,
            Entry {
                target: target.to_owned(),
                expires,
                applied: false,
            },
        );
        true
    }
}
