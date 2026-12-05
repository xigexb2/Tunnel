//! 轮换时从配置的根 CA 签发新的 Tunnel CA，或读取已生成的证书。

use anyhow::{Result, ensure};
use std::{env, path::PathBuf};
use tunnel_pki::{
    RootCaFiles, TrustMaterial, TrustStage, TrustStageResult, prepare_trust_material,
};

#[derive(Clone)]
pub(in crate::gateway_rotation::material) enum Successor {
    Prepared(PathBuf),
    AuthorizedSigner(RootCaFiles),
    DeploymentRoot(RootCaFiles),
}

impl Successor {
    pub(super) fn load(rotation_root: Option<RootCaFiles>, managed: bool) -> Option<Self> {
        if let Some(directory) = env::var_os("TUNNEL_PKI_SUCCESSOR_DIR") {
            return Some(Self::Prepared(directory.into()));
        }
        if !managed {
            return None;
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
            Self::Prepared(directory) => TrustMaterial::load(directory)
                .and_then(|material| material.describe())
                .is_ok_and(|candidate| candidate.signing_root == active.signing_root),
            Self::AuthorizedSigner(_) | Self::DeploymentRoot(_) => true,
        }
    }

    fn verify_activation(
        &self,
        current: &TrustMaterial,
        output: &TrustMaterial,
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
            let current_expiry = current.issuer()?.expires_at();
            let candidate = output.issuer()?;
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
        current: &TrustMaterial,
        host: &str,
        stage: TrustStage,
        active: &TrustStageResult,
        automatic: bool,
    ) -> Result<TrustMaterial> {
        match self {
            Self::Prepared(directory) => {
                let candidate = TrustMaterial::load(directory)?;
                if matches!(stage, TrustStage::Activate) {
                    self.verify_activation(
                        current,
                        &candidate,
                        active,
                        &candidate.describe()?,
                        automatic,
                    )?;
                }
                let prepared = prepare_trust_material(current, Some(&candidate), host, stage)?;
                if matches!(stage, TrustStage::Activate) {
                    self.verify_activation(
                        current,
                        &prepared,
                        active,
                        &prepared.describe()?,
                        automatic,
                    )?;
                }
                Ok(prepared)
            }
            Self::AuthorizedSigner(root) | Self::DeploymentRoot(root) => {
                ensure!(
                    matches!(stage, TrustStage::Activate),
                    "授权签名目录仅用于启用同根后继中间 CA"
                );
                root.check_signing_root(&active.signing_root)?;
                let candidate = TrustMaterial::from_issued(root.issue()?)?;
                self.check_candidate(
                    &candidate,
                    &candidate.describe()?,
                    active,
                    current,
                    automatic,
                )?;
                let prepared = prepare_trust_material(current, Some(&candidate), host, stage)?;
                self.verify_activation(
                    current,
                    &prepared,
                    active,
                    &prepared.describe()?,
                    automatic,
                )?;
                Ok(prepared)
            }
        }
    }

    fn check_candidate(
        &self,
        material: &TrustMaterial,
        candidate: &TrustStageResult,
        active: &TrustStageResult,
        current: &TrustMaterial,
        automatic: bool,
    ) -> Result<()> {
        let issuer = material.issuer()?;
        ensure!(
            candidate.signing_root == active.signing_root
                && candidate.issuer == issuer.fingerprint()
                && candidate.issuer != active.issuer,
            "新 Tunnel CA 必须由当前根 CA 签发且使用新的证书"
        );
        let expiry = current.issuer()?.expires_at();
        // 自动轮换应推进有效期，手动更换部署根签发的密钥时允许有效期持平。
        let extends_expiry = automatic || matches!(self, Self::AuthorizedSigner(_));
        ensure!(
            issuer.expires_at() >= expiry && (!extends_expiry || issuer.expires_at() > expiry),
            "新 Tunnel CA 的有效期不足以接替当前证书"
        );
        Ok(())
    }
}
