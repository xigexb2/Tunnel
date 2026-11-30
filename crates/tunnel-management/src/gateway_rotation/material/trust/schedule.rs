//! 只调度预授权、同一受信根下的后继 CA，跨根切换仍要求核对设备信任。

use super::TRUST;
use anyhow::{Context, Result, ensure};
use std::{env, path::Path};
use tunnel_pki::{self as pki, Issuer, TrustStageResult};
use tunnel_storage::{Database, material_rotation::Request};

const BEFORE_EXPIRY: &str = "XIGEXB_PKI_AUTO_ADVANCE_BEFORE_SECS";

pub(in crate::gateway_rotation::material) struct Schedule {
    pub due_at: i64,
    pub successor_issuer: String,
}

impl Schedule {
    pub(super) fn load(
        current: &Path,
        active: &TrustStageResult,
        successor: Option<&Path>,
    ) -> Result<Option<Self>> {
        let Some(seconds) = env::var_os(BEFORE_EXPIRY) else {
            return Ok(None);
        };
        let seconds: i64 = seconds
            .to_str()
            .context("自动 CA 轮换提前量必须是秒数")?
            .parse()
            .context("自动 CA 轮换提前量必须是秒数")?;
        ensure!(
            (3600..=2_592_000).contains(&seconds),
            "自动 CA 轮换提前量须在一小时至三十天之间"
        );
        let successor = successor.context("自动 CA 轮换须配置已签名的后继目录")?;
        let candidate = pki::describe_trust(successor).context("预检自动 CA 轮换候选")?;
        if candidate.issuer == active.issuer {
            return Ok(None);
        }
        if active.trusted_roots.len() != 1
            || candidate.trusted_roots.as_slice() != [active.signing_root.as_str()]
        {
            // 根信任切换依赖客户端已安装的信任包，不能按日历推断已完成。
            return Ok(None);
        }
        let active_expiry = Issuer::load(current)?.expires_at();
        let candidate_issuer = Issuer::load(successor)?;
        ensure!(
            candidate_issuer.fingerprint() == candidate.issuer,
            "自动 CA 候选在预检期间发生变化"
        );
        ensure!(
            candidate_issuer.expires_at() > active_expiry,
            "自动 CA 轮换候选须延长签发有效期"
        );
        Ok(Some(Self {
            due_at: active_expiry.saturating_sub(seconds),
            successor_issuer: candidate.issuer,
        }))
    }

    pub(super) async fn queue_due(&self, db: &Database, generation: &str) -> Result<()> {
        if pki::now() < self.due_at {
            return Ok(());
        }
        let key = pki::fingerprint(format!("{generation}:{}", self.successor_issuer).as_bytes());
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
        candidate.issuer == self.successor_issuer
            && candidate.trusted_roots == active.trusted_roots
            && candidate.signing_root == active.signing_root
    }
}
