//! 通信口令的分发文件和认证口令环作为同一托管代次落盘。

use super::{TRANSPORT_RING, TRANSPORT_RING_LIMIT, exists, read_regular};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tunnel_pki as pki;
use tunnel_transport::TransportTokenGate;
use zeroize::{Zeroize, Zeroizing};

const ACTIVE: &str = "transport.token";
const OVERLAP_SECONDS: i64 = 3600;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ring {
    revision: u64,
    active: String,
    previous: Option<Previous>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Previous {
    token: String,
    expires_at: i64,
}

impl Drop for Ring {
    fn drop(&mut self) {
        self.active.zeroize();
    }
}

impl Drop for Previous {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

pub(super) fn stage(current: &Path, candidate: &Path, retire: bool) -> Result<()> {
    let active = read_regular(&current.join(ACTIVE), 46)?;
    let active_text = std::str::from_utf8(&active)?;
    let active_text = active_text
        .strip_suffix("\r\n")
        .or_else(|| active_text.strip_suffix('\n'))
        .unwrap_or(active_text);
    let ring_path = current.join(TRANSPORT_RING);
    let current_ring = if exists(&ring_path)? {
        let bytes = read_regular(&ring_path, TRANSPORT_RING_LIMIT)?;
        TransportTokenGate::from_managed_ring(&active, &bytes)?;
        Some(serde_json::from_slice::<Ring>(&bytes)?)
    } else {
        None
    };
    let revision = current_ring
        .as_ref()
        .map_or(0, |ring| ring.revision)
        .checked_add(1)
        .context("通信口令代次耗尽")?;
    let previous = current_ring
        .as_ref()
        .and_then(|ring| ring.previous.as_ref());
    let now = pki::now();
    let ring = if retire {
        ensure!(previous.is_some(), "当前通信口令代次没有旧口令可撤下");
        Ring {
            revision,
            active: active_text.to_owned(),
            previous: None,
        }
    } else {
        ensure!(
            previous.is_none_or(|old| old.expires_at <= now),
            "上一代通信口令仍在兼容期，请先完成迁移"
        );
        Ring {
            revision,
            active: pki::random_secret(),
            previous: Some(Previous {
                token: active_text.to_owned(),
                expires_at: now + OVERLAP_SECONDS,
            }),
        }
    };
    let payload = Zeroizing::new(serde_json::to_vec(&ring)?);
    TransportTokenGate::from_managed_ring(ring.active.as_bytes(), &payload)?;
    pki::write_new(&candidate.join(ACTIVE), ring.active.as_bytes())?;
    pki::write_new(&candidate.join(TRANSPORT_RING), &payload)
}
