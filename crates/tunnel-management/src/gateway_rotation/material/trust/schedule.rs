//! 只调度预授权、同一受信根下的后继 CA，跨根切换仍要求核对设备信任。

use super::{Successor, TRUST};
use anyhow::{Context, Result, ensure};
use std::env;
use tunnel_pki::{self as pki, TrustMaterial, TrustStageResult};
use tunnel_storage::{Database, material_rotation::Request};

const BEFORE_EXPIRY: &str = "TUNNEL_PKI_AUTO_ADVANCE_BEFORE_SECS";
const DEFAULT_BEFORE_EXPIRY: i64 = 7 * 24 * 60 * 60;

pub(in crate::gateway_rotation::material) struct Schedule {
    pub due_at: i64,
    successor_issuer: Option<String>,
}

impl Schedule {
    pub(super) fn load(
        current: &TrustMaterial,
        active: &TrustStageResult,
        successor: Option<&Successor>,
    ) -> Result<Option<Self>> {
        let seconds = match env::var_os(BEFORE_EXPIRY) {
            Some(value) => value
                .to_str()
                .context("自动 CA 轮换提前量必须是秒数")?
                .parse()
                .context("自动 CA 轮换提前量必须是秒数")?,
            None if matches!(successor, Some(Successor::DeploymentRoot(_))) => {
                DEFAULT_BEFORE_EXPIRY
            }
            None => return Ok(None),
        };
        ensure!(
            (3600..=2_592_000).contains(&seconds),
            "自动 CA 轮换提前量须在一小时至三十天之间"
        );
        let successor = successor.context("自动 CA 轮换须配置后继中间 CA 来源")?;
        let active_expiry = current.issuer()?.expires_at();
        let due_at = active_expiry.saturating_sub(seconds);
        if active.trusted_roots.len() != 1 {
            // 根信任切换依赖客户端已安装的信任包，不能按日历推断已完成。
            return Ok(None);
        }
        let Successor::Prepared(directory) = successor else {
            return Ok(Some(Self {
                due_at,
                successor_issuer: None,
            }));
        };
        let material = TrustMaterial::load(directory).context("读取自动 CA 轮换候选")?;
        let candidate = material.describe().context("预检自动 CA 轮换候选")?;
        if candidate.issuer == active.issuer {
            return Ok(None);
        }
        if candidate.trusted_roots.as_slice() != [active.signing_root.as_str()] {
            return Ok(None);
        }
        let candidate_issuer = material.issuer()?;
        ensure!(
            candidate_issuer.fingerprint() == candidate.issuer,
            "自动 CA 候选在预检期间发生变化"
        );
        ensure!(
            candidate_issuer.expires_at() > active_expiry,
            "自动 CA 轮换候选须延长签发有效期"
        );
        Ok(Some(Self {
            due_at,
            successor_issuer: Some(candidate.issuer),
        }))
    }

    pub(super) async fn queue_due(&self, db: &Database, generation: &str) -> Result<()> {
        let now = pki::now();
        if now < self.due_at {
            return Ok(());
        }
        let key = match &self.successor_issuer {
            Some(issuer) => format!("{generation}:{issuer}"),
            // 签名目录暂时不可读时，每十五分钟至多重新签发一次。
            None => format!("{generation}:signer:{}", now.div_euclid(900)),
        };
        let key = pki::fingerprint(key.as_bytes());
        db.queue_material_rotation(
            Request {
                resource: TRUST,
                action: "activate",
                actor: "system",
                request_key: &key,
                source: "automatic",
                expected_generation: generation,
            },
            generation,
        )
        .await?;
        Ok(())
    }

    pub(super) fn approves(&self, candidate: &TrustStageResult, active: &TrustStageResult) -> bool {
        candidate.issuer != active.issuer
            && self
                .successor_issuer
                .as_ref()
                .is_none_or(|issuer| candidate.issuer == *issuer)
            && candidate.trusted_roots == active.trusted_roots
            && candidate.signing_root == active.signing_root
    }
}
