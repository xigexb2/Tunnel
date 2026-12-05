//! 同一材料代次中的传输口令和限时读口令

use super::read_input;
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tunnel_pki as pki;
use tunnel_transport::TransportTokenGate;
use zeroize::{Zeroize, Zeroizing};

const OVERLAP_SECONDS: i64 = 3600;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ring {
    revision: u64,
    active: String,
    previous: Option<Previous>,
}

#[derive(Clone, Deserialize, Serialize)]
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

impl Ring {
    /// 导入显式口令或口令环，缺省时生成首代口令
    pub(super) fn initial(token: Option<&Path>, ring: Option<&Path>) -> Result<Self> {
        if let Some(path) = ring {
            let input = read_input(path, 1024, false)?;
            return serde_json::from_str(&input).map_err(|_| anyhow!("通信口令环格式无效"));
        }
        let active = match token {
            Some(path) => {
                let input = read_input(path, 45, false)?;
                input
                    .strip_suffix("\r\n")
                    .or_else(|| input.strip_suffix('\n'))
                    .unwrap_or(&input)
                    .to_owned()
            }
            None => pki::random_secret(),
        };
        Ok(Self {
            revision: 1,
            active,
            previous: None,
        })
    }

    /// 重用传输层对口令及限时重叠窗口的格式校验
    pub(super) fn gate(&self) -> Result<TransportTokenGate> {
        let payload = Zeroizing::new(serde_json::to_vec(self)?);
        TransportTokenGate::from_managed_ring(self.active.as_bytes(), &payload)
    }

    /// 建立一小时重叠窗口或明确撤下旧口令，保留单调代次
    pub(super) fn rotate(&self, retire: bool) -> Result<Self> {
        let revision = self.revision.checked_add(1).context("通信口令代次耗尽")?;
        if retire {
            ensure!(self.previous.is_some(), "当前通信口令代次没有旧口令可撤下");
            return Ok(Self {
                revision,
                active: self.active.clone(),
                previous: None,
            });
        }
        let now = pki::now();
        ensure!(
            self.previous
                .as_ref()
                .is_none_or(|old| old.expires_at <= now),
            "上一代通信口令仍在轮换宽限期，请先撤下"
        );
        Ok(Self {
            revision,
            active: pki::random_secret(),
            previous: Some(Previous {
                token: self.active.clone(),
                expires_at: now + OVERLAP_SECONDS,
            }),
        })
    }
}
