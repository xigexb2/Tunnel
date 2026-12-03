//! 轮换时从配置的根 CA 签发新的 Tunnel CA，或读取已生成的证书。

use anyhow::{Result, ensure};
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use tunnel_pki::{self as pki, Issuer, RootCaFiles, TrustStage, TrustStageResult};

#[derive(Clone)]
pub(in crate::gateway_rotation::material) enum Successor {
    Prepared(PathBuf),
    AuthorizedSigner(RootCaFiles),
    DeploymentRoot(RootCaFiles),
}

impl Successor {
    pub(super) fn load(rotation_root: Option<RootCaFiles>) -> Option<Self> {
        if let Some(directory) = env::var_os("TUNNEL_PKI_SUCCESSOR_DIR") {
            return Some(Self::Prepared(directory.into()));
        }
        env::var_os("TUNNEL_PKI_ROTATION_SIGNER_DIR")
            .map(|directory| {
                let directory = PathBuf::from(directory);
                Self::AuthorizedSigner(RootCaFiles::new(
                    directory.join("root.pem"),
                    directory.join("root.key"),
                ))
            })
            .or_else(|| rotation_root.map(Self::DeploymentRoot))
    }

    pub(in crate::gateway_rotation::material) fn source(&self) -> &'static str {
        match self {
            Self::Prepared(_) => "prepared",
            Self::AuthorizedSigner(_) | Self::DeploymentRoot(_) => "authorized_signer",
        }
    }

    pub(in crate::gateway_rotation::material) fn can_prepare_overlap(&self) -> bool {
        matches!(self, Self::Prepared(_))
    }

    pub(super) fn shares_signing_root(&self, active: &TrustStageResult) -> bool {
        match self {
            Self::Prepared(directory) => pki::describe_trust(directory)
                .is_ok_and(|candidate| candidate.signing_root == active.signing_root),
            Self::AuthorizedSigner(_) | Self::DeploymentRoot(_) => true,
        }
    }

    pub(super) fn verify_stage(
        &self,
        current: &Path,
        output: &Path,
        active: &TrustStageResult,
        automatic: bool,
    ) -> Result<TrustStageResult> {
        let result = pki::describe_trust(output)?;
        self.verify_activation(current, output, active, &result, automatic)?;
        Ok(result)
    }

    fn verify_activation(
        &self,
        current: &Path,
        output: &Path,
        active: &TrustStageResult,
        result: &TrustStageResult,
        automatic: bool,
    ) -> Result<()> {
        if matches!(self, Self::AuthorizedSigner(_) | Self::DeploymentRoot(_)) {
            self.check_candidate(output, result, active, current, automatic)?;
            ensure!(
                result.trusted_roots == active.trusted_roots,
                "后继中间 CA 改变了既有根信任"
            );
        } else if result.signing_root == active.signing_root {
            let current_expiry = Issuer::load(current)?.expires_at();
            let candidate = Issuer::load(output)?;
            ensure!(
                candidate.fingerprint() == result.issuer
                    && candidate.expires_at() >= current_expiry,
                "同根后继中间 CA 的有效期不能早于当前中间 CA"
            );
        }
        Ok(())
    }

    pub(super) fn prepare(
        &self,
        current: &Path,
        output: &Path,
        host: &str,
        stage: TrustStage,
        active: &TrustStageResult,
        automatic: bool,
    ) -> Result<TrustStageResult> {
        match self {
            Self::Prepared(directory) => {
                if matches!(stage, TrustStage::Activate) {
                    let candidate = pki::describe_trust(directory)?;
                    self.verify_activation(current, directory, active, &candidate, automatic)?;
                }
                let prepared =
                    pki::prepare_trust_stage(current, Some(directory), output, host, stage)?;
                if matches!(stage, TrustStage::Activate) {
                    self.verify_activation(current, output, active, &prepared, automatic)?;
                }
                Ok(prepared)
            }
            Self::AuthorizedSigner(root) | Self::DeploymentRoot(root) => {
                ensure!(
                    matches!(stage, TrustStage::Activate),
                    "授权签名目录仅用于启用同根后继中间 CA"
                );
                let candidate_dir = output.with_extension("signed");
                if !candidate_dir.is_dir() {
                    root.issue_successor(&candidate_dir, &active.signing_root)?;
                }
                let result = (|| {
                    let candidate = pki::describe_trust(&candidate_dir)?;
                    self.check_candidate(&candidate_dir, &candidate, active, current, automatic)?;
                    let result = pki::prepare_trust_stage(
                        current,
                        Some(&candidate_dir),
                        output,
                        host,
                        stage,
                    )?;
                    ensure!(
                        result.signing_root == active.signing_root
                            && result.trusted_roots == active.trusted_roots,
                        "后继中间 CA 改变了既有根信任"
                    );
                    Ok(result)
                })();
                // 中间 CA 私钥装配完成后，删除同一操作的临时候选副本。
                for file in ["issuer.key", "issuer.pem", "root.pem"] {
                    let _ = fs::remove_file(candidate_dir.join(file));
                }
                let _ = fs::remove_dir(&candidate_dir);
                result
            }
        }
    }

    fn check_candidate(
        &self,
        directory: &Path,
        candidate: &TrustStageResult,
        active: &TrustStageResult,
        current: &Path,
        automatic: bool,
    ) -> Result<()> {
        let issuer = Issuer::load(directory)?;
        ensure!(
            candidate.signing_root == active.signing_root
                && candidate.issuer == issuer.fingerprint()
                && candidate.issuer != active.issuer,
            "新 Tunnel CA 必须由当前根 CA 签发且使用新的证书"
        );
        let expiry = Issuer::load(current)?.expires_at();
        // 自动轮换应推进有效期，手动更换部署根签发的密钥时允许有效期持平。
        let extends_expiry = automatic || matches!(self, Self::AuthorizedSigner(_));
        ensure!(
            issuer.expires_at() >= expiry && (!extends_expiry || issuer.expires_at() > expiry),
            "新 Tunnel CA 的有效期不足以接替当前证书"
        );
        Ok(())
    }
}
