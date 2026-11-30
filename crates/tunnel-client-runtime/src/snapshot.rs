//! 候选目标受本机许可约束。重连后网关会下发同一持久版本。

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    time::Duration,
};
use tokio::time::Instant;
use tunnel_protocol::snapshot::{Ack, Command, Stage, Version};

#[derive(Default)]
pub(crate) struct LocalSnapshots {
    entries: HashMap<Version, Entry>,
}

struct Entry {
    target: SocketAddr,
    expires: Instant,
    applied: bool,
}

impl LocalSnapshots {
    pub(crate) fn confirm(&mut self, command: Command, allowed: &HashSet<SocketAddr>) -> Ack {
        let version = command.version();
        let now = Instant::now();
        self.entries.retain(|_, entry| entry.expires > now);
        let stage = match command {
            Command::Prepare { target, .. }
                if version.revision > 0
                    && allowed.contains(&target)
                    && self.prepare(version, target, now) =>
            {
                Stage::Prepared
            }
            Command::Commit { .. } => match self.entries.get_mut(&version) {
                Some(entry) if allowed.contains(&entry.target) => {
                    entry.applied = true;
                    Stage::Applied
                }
                _ => Stage::Rejected,
            },
            _ => Stage::Rejected,
        };
        Ack { version, stage }
    }

    fn prepare(&mut self, version: Version, target: SocketAddr, now: Instant) -> bool {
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
                target,
                expires,
                applied: false,
            },
        );
        true
    }
}
