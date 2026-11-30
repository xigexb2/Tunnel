//! 后继中间 CA 由离线预签目录或部署显式授权的根签名目录提供。

use anyhow::{Context, Result, ensure};
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use tunnel_pki::{self as pki, Issuer, TrustStage, TrustStageResult};

#[derive(Clone)]
pub(in crate::gateway_rotation::material) enum Successor {
    Prepared(PathBuf),
    AuthorizedSigner(PathBuf),
}

impl Successor {
    pub(super) fn load() -> Option<Self> {
        if let Some(directory) = env::var_os("XIGEXB_PKI_SUCCESSOR_DIR") {
            return Some(Self::Prepared(directory.into()));
        }
        env::var_os("XIGEXB_PKI_ROTATION_SIGNER_DIR")
            .map(|directory| Self::AuthorizedSigner(directory.into()))
    }

    pub(in crate::gateway_rotation::material) fn source(&self) -> &'static str {
        match self {
            Self::Prepared(_) => "prepared",
            Self::AuthorizedSigner(_) => "authorized_signer",
        }
    }

    pub(in crate::gateway_rotation::material) fn can_prepare_overlap(&self) -> bool {
        matches!(self, Self::Prepared(_))
    }

    pub(super) fn shares_signing_root(&self, active: &TrustStageResult) -> bool {
        match self {
            Self::Prepared(directory) => pki::describe_trust(directory)
                .is_ok_and(|candidate| candidate.signing_root == active.signing_root),
            Self::AuthorizedSigner(_) => true,
        }
    }

    pub(super) fn verify_stage(
        &self,
        current: &Path,
        output: &Path,
        active: &TrustStageResult,
    ) -> Result<TrustStageResult> {
        let result = pki::describe_trust(output)?;
        self.verify_activation(current, output, active, &result)?;
        Ok(result)
    }

    fn verify_activation(
        &self,
        current: &Path,
        output: &Path,
        active: &TrustStageResult,
        result: &TrustStageResult,
    ) -> Result<()> {
        if matches!(self, Self::AuthorizedSigner(_)) {
            let expiry = Issuer::load(current)?.expires_at();
            Self::check_candidate(output, result, active, expiry)?;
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
    ) -> Result<TrustStageResult> {
        match self {
            Self::Prepared(directory) => {
                if matches!(stage, TrustStage::Activate) {
                    let candidate = pki::describe_trust(directory)?;
                    self.verify_activation(current, directory, active, &candidate)?;
                }
                let prepared =
                    pki::prepare_trust_stage(current, Some(directory), output, host, stage)?;
                if matches!(stage, TrustStage::Activate) {
                    self.verify_activation(current, output, active, &prepared)?;
                }
                Ok(prepared)
            }
            Self::AuthorizedSigner(directory) => {
                ensure!(
                    matches!(stage, TrustStage::Activate),
                    "授权签名目录仅用于启用同根后继中间 CA"
                );
                let expiry = Issuer::load(current)?.expires_at();
                let candidate_dir = output.with_extension("signed");
                if !candidate_dir.is_dir() {
                    let signer = active.signing_root.as_str();
                    Self::check_signer_root(directory, signer)?;
                    pki::issue_successor(directory, &candidate_dir)?;
                }
                let result = (|| {
                    let candidate = pki::describe_trust(&candidate_dir)?;
                    Self::check_candidate(&candidate_dir, &candidate, active, expiry)?;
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

    pub(super) fn check_signer_root(directory: &Path, expected: &str) -> Result<()> {
        let root = fs::read_to_string(directory.join("root.pem")).context("读取授权签名根证书")?;
        let roots = pki::certificates(&root)?;
        let [root] = roots.as_slice() else {
            anyhow::bail!("授权签名目录必须只包含一个根证书");
        };
        ensure!(
            pki::fingerprint(root.as_ref()) == expected,
            "授权签名根与当前中间 CA 的签发根不一致"
        );
        Ok(())
    }

    fn check_candidate(
        directory: &Path,
        candidate: &TrustStageResult,
        active: &TrustStageResult,
        expiry: i64,
    ) -> Result<()> {
        let issuer = Issuer::load(directory)?;
        ensure!(
            candidate.signing_root == active.signing_root
                && candidate.issuer == issuer.fingerprint()
                && candidate.issuer != active.issuer
                && issuer.expires_at() > expiry,
            "后继中间 CA 必须由当前根签署并延长签发有效期"
        );
        Ok(())
    }
}
